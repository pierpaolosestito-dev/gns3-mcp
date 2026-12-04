"""Bounded, shared renderer for GNS3 topology resources and local exports."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import stat
import struct
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from fastmcp import Context
from pydantic import StrictBool, StrictInt, StrictStr

_PROJECT_BODY_MAX_BYTES = 1024 * 1024
_PROJECTS_MAX_COUNT = 5_000
_TOPOLOGY_BODY_MAX_BYTES = 8 * 1024 * 1024
_SYMBOL_RAW_MAX_BYTES = 128 * 1024
_SYMBOL_TOTAL_MAX_BYTES = 1024 * 1024
_SYMBOL_MAX_COUNT = 32
_DRAWING_MAX_BYTES = 256 * 1024
_DRAWING_TOTAL_MAX_BYTES = 1024 * 1024
_NODES_MAX_COUNT = 5_000
_LINKS_MAX_COUNT = 20_000
_DRAWINGS_MAX_COUNT = 5_000
_SVG_MAX_BYTES = 4 * 1024 * 1024
_PNG_MAX_BYTES = 16 * 1024 * 1024
_MAX_DIMENSION = 16_384
_MAX_PIXEL_AREA = 16_777_216
_MAX_COORDINATE = 1_000_000
_REQUEST_TIMEOUT_SECONDS = 20
_DEADLINE_SECONDS = 120
_SVG_NS = "http://www.w3.org/2000/svg"
_NODE_STATUS_VALUES = frozenset({"started", "stopped", "suspended", "starting", "stopping"})
_NODE_STATUS_COLORS = {
    "started": "#00aa00",
    "stopped": "#ff0000",
    "suspended": "#ffaa00",
    "starting": "#808080",
    "stopping": "#808080",
    "unknown": "#808080",
}
_NUMBER_STYLE = re.compile(r"^(?:\d+(?:\.\d{1,2})?|\.\d{1,2})$")
_COLOR_STYLE = re.compile(r"^(?:#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}|black|white|red|green|blue|gray|grey)$")
_EXPORT_PLAN_KEY = secrets.token_bytes(32)
_EXPORT_OUTPUT_MAX_BYTES = 32 * 1024
_EXPORT_ALLOWED_DIRS_ENV = "GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS"
_EXPORT_STEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
_EXPORT_RESERVED_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$",
    re.IGNORECASE,
)
_EXPORT_HASH_TEXT = re.compile(r"^[a-fA-F0-9]{64}$")
_EXPORT_REPARSE_POINT = 0x400
_EXPORT_CONFIRMATION_NEXT_ACTION = (
    "Repeat with confirm=true and this exact expected_plan_hmac_sha256."
)
_EXPORT_PNG_WARNING = "PNG renderer unavailable; only SVG can be written."


class TopologyDiagramError(ValueError):
    """Expected diagram failure with a safe, stable error code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class _Diagram:
    svg: str
    bounds: dict[str, int]
    nodes_count: int
    links_count: int
    drawings_count: int
    omitted_symbols: int


@dataclass(frozen=True)
class _DiagramExportTarget:
    stem: Path
    basename: str
    root_index: int
    root: Path
    outputs: dict[str, Path]


class _DiagramDestinationExists(FileExistsError):
    def __init__(self, filename: str):
        self.filename = filename
        super().__init__("A topology diagram destination already exists")


def _reject_export_reparse_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise ValueError("A topology export path component could not be inspected") from exc
        if stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & _EXPORT_REPARSE_POINT
        ):
            raise PermissionError("Topology export paths cannot contain symlinks or reparse points")


def _load_diagram_export_roots() -> tuple[Path, ...]:
    raw_value = os.getenv(_EXPORT_ALLOWED_DIRS_ENV, "").strip()
    if not raw_value:
        raise PermissionError("Topology diagram export is disabled")
    roots: list[Path] = []
    for item in raw_value.split(os.pathsep):
        if not item.strip():
            continue
        configured = Path(item.strip()).expanduser()
        _reject_export_reparse_components(configured)
        root = configured.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("A configured topology export root is not a directory")
        roots.append(root)
    if not roots:
        raise PermissionError("Topology diagram export has no valid configured roots")
    return tuple(roots)


def _resolve_diagram_export_target(
    output_path: str,
    format: str,
    roots: tuple[Path, ...],
) -> _DiagramExportTarget:
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        raise ValueError("output_path must name one local topology diagram stem")
    raw_stem = Path(output_path).expanduser()
    basename = raw_stem.name
    if (
        not basename
        or basename in {".", ".."}
        or basename.endswith((".", " "))
        or _EXPORT_STEM.fullmatch(basename) is None
        or _EXPORT_RESERVED_NAME.fullmatch(basename) is not None
        or basename.casefold().endswith((".svg", ".png", ".gif", ".jpg", ".jpeg"))
        or any(ord(char) < 32 or ord(char) == 127 for char in basename)
    ):
        raise ValueError("output_path must end in a safe extensionless ASCII basename")

    raw_parent = Path(os.path.abspath(raw_stem.parent))
    _reject_export_reparse_components(raw_parent)
    parent = raw_parent.resolve(strict=True)
    if not parent.is_dir():
        raise ValueError("The topology diagram destination directory does not exist")
    candidates = [
        (index, root)
        for index, root in enumerate(roots)
        if parent.is_relative_to(root)
    ]
    if not candidates:
        raise PermissionError("The destination is outside the configured topology export roots")
    root_index, selected_root = max(candidates, key=lambda candidate: len(candidate[1].parts))
    stem = parent / basename
    output_formats = ("svg", "png") if format == "both" else (format,)
    outputs = {item: parent / f"{basename}.{item}" for item in output_formats}
    for item in output_formats:
        target = outputs[item]
        if os.path.lexists(target):
            raise _DiagramDestinationExists(target.name)
    return _DiagramExportTarget(
        stem=stem,
        basename=basename,
        root_index=root_index,
        root=selected_root,
        outputs=outputs,
    )


def _diagram_export_fingerprint(plan: dict[str, Any]) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_EXPORT_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _diagram_export_json(payload: dict[str, Any]) -> str:
    result = json.dumps(payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    if len(result.encode("utf-8")) > _EXPORT_OUTPUT_MAX_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "topology_export_output_over_limit"},
            separators=(",", ":"),
        )
    return result


def _diagram_export_plan(
    *,
    project_id: str,
    format: str,
    crop: dict[str, int | None],
    target: _DiagramExportTarget,
    diagram: _Diagram,
    svg_bytes: bytes,
    png_bytes: bytes | None,
    png_unavailable: bool,
) -> dict[str, Any]:
    files = [
        {
            "format": item,
            "file_name": path.name,
            "byte_count": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        for item, path, data in (
            ("svg", target.outputs.get("svg"), svg_bytes),
            ("png", target.outputs.get("png"), png_bytes),
        )
        if path is not None and data is not None
    ]
    return {
        "project_id": project_id,
        "format": format,
        "crop": crop,
        "destination_identity": str(target.stem),
        "root_index": target.root_index,
        "root_identity": str(target.root),
        "files": files,
        "unavailable_formats": ["png"] if png_unavailable else [],
        "unavailable_file_names": (
            [target.outputs["png"].name] if png_unavailable else []
        ),
        "png_renderer_unavailable": png_unavailable,
        "bounds": diagram.bounds,
        "nodes_count": diagram.nodes_count,
        "links_count": diagram.links_count,
        "drawings_count": diagram.drawings_count,
        "omitted_symbol_count": diagram.omitted_symbols,
    }


def _diagram_export_public_plan(
    plan: dict[str, Any],
    *,
    status: str,
    message: str,
    fingerprint: str,
    confirmation_required: bool,
) -> dict[str, Any]:
    return {
        "status": status,
        "message": message,
        "project_id": plan["project_id"],
        "format": plan["format"],
        "files": plan["files"],
        "unavailable_formats": plan["unavailable_formats"],
        "unavailable_file_names": plan["unavailable_file_names"],
        "png_renderer_unavailable": plan["png_renderer_unavailable"],
        "warning": _EXPORT_PNG_WARNING if plan["png_renderer_unavailable"] else None,
        "bounds": plan["bounds"],
        "nodes_count": plan["nodes_count"],
        "links_count": plan["links_count"],
        "drawings_count": plan["drawings_count"],
        "omitted_symbol_count": plan["omitted_symbol_count"],
        "destination_path_returned": False,
        "existing_files_overwritten": False,
        "allowlist_root_index": plan["root_index"],
        "max_svg_bytes": _SVG_MAX_BYTES,
        "max_png_bytes": _PNG_MAX_BYTES,
        "deadline_seconds": _DEADLINE_SECONDS,
        "plan_hmac_sha256": fingerprint,
        "confirmation_required": confirmation_required,
        "next_action": _EXPORT_CONFIRMATION_NEXT_ACTION if confirmation_required else None,
    }


def _publish_diagram_files(
    files: list[tuple[str, Path, bytes]],
) -> dict[str, Any]:
    import logging

    staged: list[tuple[str, Path, Path, bytes]] = []
    created: list[str] = []
    all_names = [path.name for _format, path, _data in files]
    try:
        for file_format, destination, data in files:
            _reject_export_reparse_components(destination.parent)
            descriptor, staged_name = tempfile.mkstemp(
                dir=destination.parent,
                prefix=f".{destination.name}.",
                suffix=".gns3-mcp-tmp",
            )
            staged_path = Path(staged_name)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            except BaseException:
                try:
                    staged_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            staged.append((file_format, staged_path, destination, data))
    except Exception as exc:
        for _file_format, staged_path, _destination, _data in staged:
            try:
                staged_path.unlink(missing_ok=True)
            except OSError:
                pass
        return {
            "files_created": [],
            "files_not_created": all_names,
            "failure_category": "topology_export_staging_failed",
            "error_type": type(exc).__name__[:80],
        }

    try:
        for index, (_file_format, staged_path, destination, _data) in enumerate(staged):
            try:
                _reject_export_reparse_components(destination.parent)
                os.link(staged_path, destination)
                created.append(destination.name)
            except Exception as exc:
                try:
                    if os.path.samefile(staged_path, destination):
                        created.append(destination.name)
                        continue
                except OSError:
                    pass
                try:
                    destination_exists = os.path.lexists(destination)
                except OSError:
                    destination_exists = False
                failure_category = (
                    "topology_export_destination_exists"
                    if isinstance(exc, FileExistsError) or destination_exists
                    else "topology_export_publish_failed"
                )
                return {
                    "files_created": created,
                    "files_not_created": [path.name for _, path, _ in files[index:]],
                    "failure_category": failure_category,
                    "error_type": type(exc).__name__[:80],
                }
        return {"files_created": created, "files_not_created": []}
    finally:
        for _file_format, staged_path, _destination, _data in staged:
            try:
                staged_path.unlink(missing_ok=True)
            except OSError:
                logging.getLogger(__name__).debug("Could not remove a staged topology diagram")


def _finite_number(value: Any, *, name: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TopologyDiagramError("invalid_topology_data")
    try:
        number = float(value)
    except (OverflowError, ValueError) as exc:
        raise TopologyDiagramError("geometry_out_of_range") from exc
    if not math.isfinite(number) or not low <= number <= high:
        raise TopologyDiagramError("geometry_out_of_range")
    return number


def _svg_number(value: float) -> str:
    if not math.isfinite(value):
        raise TopologyDiagramError("geometry_out_of_range")
    return format(value, ".6g")


def _node_status_color(status: str) -> str:
    return _NODE_STATUS_COLORS.get(status, _NODE_STATUS_COLORS["unknown"])


def _safe_text(value: Any, *, maximum: int = 1024) -> str:
    if not isinstance(value, str) or len(value) > maximum:
        raise TopologyDiagramError("invalid_topology_text")
    for character in value:
        codepoint = ord(character)
        if (codepoint < 32 and character not in "\t\n\r") or 0xD800 <= codepoint <= 0xDFFF:
            raise TopologyDiagramError("invalid_topology_text")
        if codepoint in {0xFFFE, 0xFFFF}:
            raise TopologyDiagramError("invalid_topology_text")
    return value


def _label_presentation(label: dict[str, Any]) -> tuple[float, str]:
    style = label.get("style", "")
    if not isinstance(style, str) or len(style) > 1024:
        return 10.0, "#000000"
    font_size = 10.0
    color = "#000000"
    for declaration in style.split(";")[:16]:
        key, separator, value = declaration.partition(":")
        if not separator:
            continue
        key = key.strip().casefold()
        value = value.strip()
        if key == "font-size" and _NUMBER_STYLE.fullmatch(value):
            candidate = float(value)
            if 1 <= candidate <= 72:
                font_size = candidate
        elif key in {"fill", "color"} and _COLOR_STYLE.fullmatch(value):
            color = value
    return font_size, color


async def _bounded_call(deadline: float, loader: Any) -> Any:
    loop = asyncio.get_running_loop()
    remaining = deadline - loop.time()
    if remaining <= 0:
        raise TopologyDiagramError("deadline_exceeded")
    try:
        return await asyncio.wait_for(
            loader(), timeout=min(_REQUEST_TIMEOUT_SECONDS, remaining)
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError as exc:
        raise TopologyDiagramError("deadline_exceeded") from exc
    except Exception as exc:
        raise TopologyDiagramError("source_read_failed") from exc


def _check_source_records(value: Any, *, maximum: int) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > maximum:
        raise TopologyDiagramError("source_record_limit_exceeded")
    if not all(isinstance(record, dict) for record in value):
        raise TopologyDiagramError("invalid_topology_data")
    return value


def _validated_drawing(svg: Any, *, x: float, y: float) -> tuple[str, float, float, int]:
    if not isinstance(svg, str):
        raise TopologyDiagramError("invalid_drawing_svg")
    try:
        raw_size = len(svg.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise TopologyDiagramError("invalid_drawing_svg") from exc
    if raw_size > _DRAWING_MAX_BYTES:
        raise TopologyDiagramError("drawing_byte_limit_exceeded")
    try:
        from tools.drawing_plan_tools import _validate_svg

        _validate_svg(svg)
        root = ET.fromstring(svg)
    except Exception as exc:
        raise TopologyDiagramError("invalid_drawing_svg") from exc
    try:
        raw_width = float(root.attrib.get("width", "nan"))
        raw_height = float(root.attrib.get("height", "nan"))
    except (TypeError, ValueError) as exc:
        raise TopologyDiagramError("invalid_drawing_svg") from exc
    width = _finite_number(
        raw_width,
        name="drawing_width",
        low=0.000001,
        high=_MAX_DIMENSION,
    )
    height = _finite_number(
        raw_height,
        name="drawing_height",
        low=0.000001,
        high=_MAX_DIMENSION,
    )
    if not -_MAX_COORDINATE <= x + width <= _MAX_COORDINATE:
        raise TopologyDiagramError("geometry_out_of_range")
    if not -_MAX_COORDINATE <= y + height <= _MAX_COORDINATE:
        raise TopologyDiagramError("geometry_out_of_range")
    serialized = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    return serialized, width, height, raw_size


def _fallback_symbol(node_type: str) -> str:
    if node_type in {
        "ethernet_switch",
        "ethernet_hub",
        "atm_switch",
        "frame_relay_switch",
    }:
        return ":/symbols/affinity/square/blue/switch_multilayer.svg"
    if node_type in {"nat", "vpcs", "cloud", "docker"}:
        return ":/symbols/classic/computer.svg"
    return ":/symbols/affinity/circle/blue/router.svg"


def _symbol_data_uri(raw: bytes, symbol_id: str) -> str | None:
    if len(raw) >= 24 and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        if raw[8:16] != b"\x00\x00\x00\rIHDR":
            return None
        width, height = struct.unpack(">II", raw[16:24])
        mime = "image/png"
    elif len(raw) >= 10 and raw[:6] in {b"GIF87a", b"GIF89a"}:
        width, height = struct.unpack("<HH", raw[6:10])
        mime = "image/gif"
    elif len(raw) >= 2 and raw.startswith(b"\xff\xd8"):
        from tools.symbol_tools import _symbol_dimensions

        try:
            width, height, kind = _symbol_dimensions(raw)
        except Exception:
            return None
        if kind != "jpeg":
            return None
        mime = "image/jpeg"
    elif symbol_id.casefold().endswith(".svg") or raw.lstrip().startswith((b"<svg", b"<?xml")):
        try:
            svg = raw.decode("utf-8-sig")
            from tools.drawing_plan_tools import _validate_svg

            _validate_svg(svg)
            root = ET.fromstring(svg)
            sanitized = ET.tostring(root, encoding="utf-8", short_empty_elements=True)
        except Exception:
            return None
        return "data:image/svg+xml;base64," + base64.b64encode(sanitized).decode("ascii")
    else:
        return None

    if (
        width < 1
        or height < 1
        or width > 4096
        or height > 4096
        or width * height > _MAX_PIXEL_AREA
    ):
        return None
    return f"data:{mime};base64," + base64.b64encode(raw).decode("ascii")


async def _read_symbol_data(
    app: Any, nodes: list[dict[str, Any]], deadline: float
) -> tuple[dict[str, str | None], int]:
    if not nodes:
        return {}, 0
    try:
        from tools.symbol_tools import _read_symbol_inventory

        inventory = await _bounded_call(
            deadline,
            lambda: _read_symbol_inventory(app.gns3),
        )
    except asyncio.CancelledError:
        raise
    except TopologyDiagramError as exc:
        if exc.code == "deadline_exceeded":
            raise
        return {}, len(nodes)
    except Exception:
        return {}, len(nodes)

    available = {record.symbol_id for record in inventory}
    cache: dict[str, str | None] = {}
    node_icons: dict[str, str | None] = {}
    reserved_bytes = 0
    omitted = 0

    async def load(symbol_id: str) -> str | None:
        nonlocal reserved_bytes
        if symbol_id in cache:
            return cache[symbol_id]
        if symbol_id not in available or len(cache) >= _SYMBOL_MAX_COUNT:
            return None
        cap = min(_SYMBOL_RAW_MAX_BYTES, _SYMBOL_TOTAL_MAX_BYTES - reserved_bytes)
        if cap <= 0:
            return None
        reserved_bytes += cap
        try:
            raw = await _bounded_call(
                deadline,
                lambda: app.gns3.get_symbol_raw(symbol_id, max_bytes=cap),
            )
            if not isinstance(raw, bytes) or len(raw) > cap:
                cache[symbol_id] = None
            else:
                reserved_bytes -= cap - len(raw)
                cache[symbol_id] = _symbol_data_uri(raw, symbol_id)
        except asyncio.CancelledError:
            raise
        except TopologyDiagramError as exc:
            if exc.code == "deadline_exceeded":
                raise
            cache[symbol_id] = None
        except Exception:
            cache[symbol_id] = None
        return cache[symbol_id]

    for node in nodes:
        primary = node.get("symbol")
        node_type = node.get("node_type", "")
        fallback = _fallback_symbol(node_type if isinstance(node_type, str) else "")
        candidates = [candidate for candidate in (primary, fallback) if isinstance(candidate, str)]
        found = None
        for candidate in dict.fromkeys(candidates):
            found = await load(candidate)
            if found:
                break
        node_icons[node["node_id"]] = found
        if not found:
            omitted += 1
    return node_icons, omitted


def _node_icon(symbol_map: dict[str, str | None], node: dict[str, Any]) -> str | None:
    return symbol_map.get(node["node_id"])


def _bounds(
    nodes: list[dict[str, Any]],
    drawings: list[tuple[dict[str, Any], str, float, float, int]],
    crop_x: Any,
    crop_y: Any,
    crop_width: Any,
    crop_height: Any,
) -> dict[str, int]:
    values = (crop_x, crop_y, crop_width, crop_height)
    if any(value is not None for value in values) and not all(value is not None for value in values):
        raise TopologyDiagramError("invalid_crop_bounds")
    if all(value is not None for value in values):
        if any(type(value) is not int for value in values):
            raise TopologyDiagramError("invalid_crop_bounds")
        x = _finite_number(crop_x, name="crop_x", low=-_MAX_COORDINATE, high=_MAX_COORDINATE)
        y = _finite_number(crop_y, name="crop_y", low=-_MAX_COORDINATE, high=_MAX_COORDINATE)
        width = _finite_number(crop_width, name="crop_width", low=1, high=_MAX_DIMENSION)
        height = _finite_number(crop_height, name="crop_height", low=1, high=_MAX_DIMENSION)
        result = {"x": int(x), "y": int(y), "width": int(width), "height": int(height)}
    else:
        min_x = min_y = math.inf
        max_x = max_y = -math.inf
        for node in nodes:
            icon_size = 78 if str(node.get("symbol", "")).casefold().endswith(".png") else 58
            x, y = node["_x"], node["_y"]
            label = node.get("label", {})
            label_x = label.get("x", 0)
            label_y = label.get("y", icon_size // 2 + 20)
            if label_x is None:
                label_x, label_y = icon_size / 2, -25
            font_size, _ = _label_presentation(label)
            text = label.get("text", node["name"])
            text_length = min(len(text) if isinstance(text, str) else len(node["name"]), 1024)
            label_width = text_length * font_size * 0.6
            label_abs_x, label_abs_y = x + label_x, y + label_y
            min_x = min(min_x, x, label_abs_x - label_width / 2 - 4)
            max_x = max(max_x, x + icon_size, label_abs_x + label_width / 2 + 4)
            min_y = min(min_y, y, label_abs_y - font_size - 4)
            max_y = max(max_y, y + icon_size, label_abs_y + font_size + 4)
        for drawing, _svg, width, height, _size in drawings:
            x, y = drawing["_x"], drawing["_y"]
            min_x, max_x = min(min_x, x), max(max_x, x + width)
            min_y, max_y = min(min_y, y), max(max_y, y + height)
        if not math.isfinite(min_x) or not math.isfinite(min_y):
            raise TopologyDiagramError("empty_project")
        x = math.floor(min_x - 50)
        y = math.floor(min_y - 50)
        width = math.ceil(max_x - min_x + 100)
        height = math.ceil(max_y - min_y + 100)
        result = {"x": x, "y": y, "width": width, "height": height}

    if (
        result["width"] > _MAX_DIMENSION
        or result["height"] > _MAX_DIMENSION
        or result["width"] * result["height"] > _MAX_PIXEL_AREA
        or result["x"] + result["width"] > _MAX_COORDINATE
        or result["y"] + result["height"] > _MAX_COORDINATE
        or result["x"] < -_MAX_COORDINATE
        or result["y"] < -_MAX_COORDINATE
    ):
        raise TopologyDiagramError("diagram_dimensions_exceeded")
    return result


async def _build_diagram(
    app: Any,
    project_id: str,
    *,
    crop_x: Any = None,
    crop_y: Any = None,
    crop_width: Any = None,
    crop_height: Any = None,
) -> _Diagram:
    try:
        exact_project_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise TopologyDiagramError("invalid_project_id") from exc
    if exact_project_id != project_id:
        raise TopologyDiagramError("invalid_project_id")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _DEADLINE_SECONDS

    project = await _bounded_call(
        deadline,
        lambda: app.gns3.get_project(
            exact_project_id, max_response_bytes=_PROJECT_BODY_MAX_BYTES
        ),
    )
    if not isinstance(project, dict) or project.get("project_id") != exact_project_id:
        raise TopologyDiagramError("project_identity_mismatch")

    raw_nodes = await _bounded_call(
        deadline,
        lambda: app.gns3.get_nodes(
            exact_project_id, max_response_bytes=_TOPOLOGY_BODY_MAX_BYTES
        ),
    )
    raw_links = await _bounded_call(
        deadline,
        lambda: app.gns3.get_links(
            exact_project_id, max_response_bytes=_TOPOLOGY_BODY_MAX_BYTES
        ),
    )
    raw_drawings = await _bounded_call(
        deadline,
        lambda: app.gns3.get_drawings(
            exact_project_id, max_response_bytes=_TOPOLOGY_BODY_MAX_BYTES
        ),
    )
    nodes = _check_source_records(raw_nodes, maximum=_NODES_MAX_COUNT)
    links = _check_source_records(raw_links, maximum=_LINKS_MAX_COUNT)
    source_drawings = _check_source_records(raw_drawings, maximum=_DRAWINGS_MAX_COUNT)

    node_map: dict[str, dict[str, Any]] = {}
    for node in nodes:
        node_id = node.get("node_id")
        if not isinstance(node_id, str) or not node_id or len(node_id) > 64 or node_id in node_map:
            raise TopologyDiagramError("invalid_topology_data")
        node["name"] = _safe_text(node.get("name"), maximum=512)
        status = node.get("status")
        if status is None:
            status = "unknown"
        elif not isinstance(status, str) or status not in _NODE_STATUS_VALUES:
            raise TopologyDiagramError("invalid_topology_data")
        node["status"] = status
        node["_x"] = _finite_number(
            node.get("x"), name="node_x", low=-_MAX_COORDINATE, high=_MAX_COORDINATE
        )
        node["_y"] = _finite_number(
            node.get("y"), name="node_y", low=-_MAX_COORDINATE, high=_MAX_COORDINATE
        )
        node["_z"] = _finite_number(node.get("z", 1), name="node_z", low=-100_000, high=100_000)
        label = node.get("label", {})
        if label is None:
            label = {}
        if not isinstance(label, dict):
            raise TopologyDiagramError("invalid_topology_data")
        label_text = label.get("text", node["name"])
        if label_text is None:
            label_text = node["name"]
        label["text"] = _safe_text(label_text)
        label_x = label.get("x", 0)
        icon_size = 78 if str(node.get("symbol", "")).casefold().endswith(".png") else 58
        label_y = label.get("y", icon_size // 2 + 20)
        if label_x is not None:
            label["x"] = _finite_number(
                label_x, name="label_x", low=-_MAX_COORDINATE, high=_MAX_COORDINATE
            )
            label["y"] = _finite_number(
                label_y, name="label_y", low=-_MAX_COORDINATE, high=_MAX_COORDINATE
            )
        label["rotation"] = _finite_number(
            label.get("rotation", 0), name="label_rotation", low=-360, high=360
        )
        node["label"] = label
        node_map[node_id] = node

    prepared_drawings: list[tuple[dict[str, Any], str, float, float, int]] = []
    drawing_bytes = 0
    for drawing in source_drawings:
        x = _finite_number(
            drawing.get("x"), name="drawing_x", low=-_MAX_COORDINATE, high=_MAX_COORDINATE
        )
        y = _finite_number(
            drawing.get("y"), name="drawing_y", low=-_MAX_COORDINATE, high=_MAX_COORDINATE
        )
        z = _finite_number(drawing.get("z", 0), name="drawing_z", low=-100_000, high=100_000)
        sanitized, width, height, size = _validated_drawing(drawing.get("svg"), x=x, y=y)
        drawing_bytes += size
        if drawing_bytes > _DRAWING_TOTAL_MAX_BYTES:
            raise TopologyDiagramError("drawing_byte_limit_exceeded")
        drawing["_x"], drawing["_y"], drawing["_z"] = x, y, z
        prepared_drawings.append((drawing, sanitized, width, height, size))

    if not nodes and not prepared_drawings:
        raise TopologyDiagramError("empty_project")

    checked_links: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    for link in links:
        endpoints = link.get("nodes")
        if not isinstance(endpoints, list) or len(endpoints) != 2:
            raise TopologyDiagramError("invalid_topology_data")
        if not all(isinstance(endpoint, dict) for endpoint in endpoints):
            raise TopologyDiagramError("invalid_topology_data")
        endpoint_a = node_map.get(endpoints[0].get("node_id"))
        endpoint_b = node_map.get(endpoints[1].get("node_id"))
        if endpoint_a is None or endpoint_b is None:
            raise TopologyDiagramError("invalid_topology_data")
        if type(link.get("suspend", False)) is not bool:
            raise TopologyDiagramError("invalid_topology_data")
        checked_links.append((link, endpoint_a, endpoint_b))

    symbol_map, omitted_symbols = await _read_symbol_data(app, nodes, deadline)
    if loop.time() >= deadline:
        raise TopologyDiagramError("deadline_exceeded")
    bounds = _bounds(
        nodes,
        prepared_drawings,
        crop_x,
        crop_y,
        crop_width,
        crop_height,
    )

    fragments: list[str] = []
    current_bytes = 0

    def append(fragment: str) -> None:
        nonlocal current_bytes
        if loop.time() >= deadline:
            raise TopologyDiagramError("deadline_exceeded")
        current_bytes += len(fragment.encode("utf-8"))
        if current_bytes > _SVG_MAX_BYTES:
            raise TopologyDiagramError("svg_output_limit_exceeded")
        fragments.append(fragment)

    append(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="{_SVG_NS}" width="{bounds["width"]}" '
        f'height="{bounds["height"]}" viewBox="{bounds["x"]} {bounds["y"]} '
        f'{bounds["width"]} {bounds["height"]}">\n'
        f'<desc>GNS3 topology diagram; omitted icons: {omitted_symbols}. '
        'Node status colors: green started, red stopped, amber suspended, gray '
        'starting/stopping/unknown. Links: green active, red suspended, gray inactive.</desc>\n'
        '<style>.node-label{dominant-baseline:text-before-edge;}'
        '.link{stroke-width:2}.link-active{stroke:#00aa00}'
        '.link-suspended{stroke:#ff0000}.link-inactive{stroke:#808080}'
        '</style>\n'
    )

    render_items: list[tuple[float, str]] = []
    for drawing, sanitized, _width, _height, _size in prepared_drawings:
        render_items.append(
            (
                drawing["_z"],
                f'<g transform="translate({_svg_number(drawing["_x"])} '
                f'{_svg_number(drawing["_y"])})">{sanitized}</g>\n',
            )
        )

    for link, node_a, node_b in checked_links:
        if loop.time() >= deadline:
            raise TopologyDiagramError("deadline_exceeded")
        size_a = 78 if str(node_a.get("symbol", "")).casefold().endswith(".png") else 58
        size_b = 78 if str(node_b.get("symbol", "")).casefold().endswith(".png") else 58
        ax, ay = node_a["_x"] + size_a / 2, node_a["_y"] + size_a / 2
        bx, by = node_b["_x"] + size_b / 2, node_b["_y"] + size_b / 2
        suspended = link.get("suspend", False)
        status_a, status_b = node_a["status"], node_b["status"]
        active = status_a == status_b == "started" and not suspended
        line_class = (
            "link-suspended" if suspended else "link-active" if active else "link-inactive"
        )
        fragment = (
            f'<line class="link {line_class}" x1="{_svg_number(ax)}" '
            f'y1="{_svg_number(ay)}" x2="{_svg_number(bx)}" '
            f'y2="{_svg_number(by)}"/>\n'
        )
        dx, dy = bx - ax, by - ay
        length = math.hypot(dx, dy)
        if length > 0:
            start_x, start_y = ax + dx / length * size_a / 2, ay + dy / length * size_a / 2
            end_x, end_y = bx - dx / length * size_b / 2, by - dy / length * size_b / 2
            color_a = "#ff0000" if suspended else _node_status_color(status_a)
            color_b = "#ff0000" if suspended else _node_status_color(status_b)
            fragment += (
                f'<circle cx="{_svg_number(start_x)}" cy="{_svg_number(start_y)}" '
                f'r="4" fill="{color_a}"/><circle cx="{_svg_number(end_x)}" '
                f'cy="{_svg_number(end_y)}" r="4" fill="{color_b}"/>\n'
            )
        z_value = min(node_a["_z"], node_b["_z"]) - 0.5
        render_items.append((z_value, fragment))

    for node in nodes:
        if loop.time() >= deadline:
            raise TopologyDiagramError("deadline_exceeded")
        icon_size = 78 if str(node.get("symbol", "")).casefold().endswith(".png") else 58
        x, y = node["_x"], node["_y"]
        icon = _node_icon(symbol_map, node)
        if icon:
            icon_fragment = (
                f'<image href="{icon}" width="{icon_size}" height="{icon_size}"/>'
            )
        else:
            color = _node_status_color(node["status"])
            fallback_text = html.escape(node["name"][:8], quote=False)
            icon_fragment = (
                f'<rect width="{icon_size}" height="{icon_size}" fill="{color}" '
                'stroke="#000000" stroke-width="2"/>'
                f'<text x="{icon_size / 2}" y="{icon_size / 2}" text-anchor="middle" '
                f'dominant-baseline="middle" fill="#ffffff">{fallback_text}</text>'
            )

        label = node.get("label", {})
        if not isinstance(label, dict):
            raise TopologyDiagramError("invalid_topology_data")
        label_text = html.escape(_safe_text(label.get("text", node["name"])), quote=False)
        label_x_offset = label.get("x", 0)
        label_y_offset = label.get("y", icon_size // 2 + 20)
        if label_x_offset is None:
            label_x, label_y, anchor = icon_size / 2, -25, "middle"
        else:
            label_x = _finite_number(
                label_x_offset,
                name="label_x",
                low=-_MAX_COORDINATE,
                high=_MAX_COORDINATE,
            )
            label_y = _finite_number(
                label_y_offset,
                name="label_y",
                low=-_MAX_COORDINATE,
                high=_MAX_COORDINATE,
            )
            if abs(label_x - icon_size / 2) < 5:
                anchor = "middle"
            elif label_x > icon_size / 2:
                anchor = "end"
            else:
                anchor = "start"
        rotation = _finite_number(
            label.get("rotation", 0), name="label_rotation", low=-360, high=360
        )
        font_size, fill = _label_presentation(label)
        transform = (
            f' transform="rotate({_svg_number(rotation)} {_svg_number(label_x)} '
            f'{_svg_number(label_y)})"'
            if rotation
            else ""
        )
        status_title = html.escape(node["status"], quote=False)
        status_indicator = (
            f'<circle cx="{icon_size - 8}" cy="8" r="6" '
            f'fill="{_node_status_color(node["status"])}" stroke="#ffffff" '
            f'stroke-width="2"><title>Node status: {status_title}</title></circle>'
        )
        node_fragment = (
            f'<g transform="translate({_svg_number(x)} {_svg_number(y)})">'
            f'<title>Node status: {status_title}</title>{icon_fragment}{status_indicator}'
            f'<text class="node-label" x="{_svg_number(label_x)}" '
            f'y="{_svg_number(label_y)}" text-anchor="{anchor}"{transform} '
            f'font-size="{_svg_number(font_size)}" font-family="sans-serif" '
            f'fill="{fill}">{label_text}</text></g>\n'
        )
        render_items.append((node["_z"], node_fragment))

    for _z_value, fragment in sorted(render_items, key=lambda item: item[0]):
        append(fragment)
    append("</svg>\n")
    svg_content = "".join(fragments)
    if loop.time() >= deadline:
        raise TopologyDiagramError("deadline_exceeded")
    try:
        root = ET.fromstring(svg_content)
    except ET.ParseError as exc:
        raise TopologyDiagramError("svg_serialization_failed") from exc
    if root.tag not in {"svg", f"{{{_SVG_NS}}}svg"}:
        raise TopologyDiagramError("svg_serialization_failed")
    return _Diagram(
        svg=svg_content,
        bounds=bounds,
        nodes_count=len(nodes),
        links_count=len(links),
        drawings_count=len(source_drawings),
        omitted_symbols=omitted_symbols,
    )


async def generate_topology_diagram_content(
    app: Any,
    project_id: str,
    format: str = "svg",
    dpi: int = 150,
) -> tuple[str, str]:
    """Generate a complete bounded SVG or a data URI containing bounded PNG bytes."""
    if not isinstance(format, str) or format not in {"svg", "png"}:
        raise TopologyDiagramError("unsupported_format")
    if type(dpi) is not int or not 36 <= dpi <= 300:
        raise TopologyDiagramError("invalid_dpi")
    diagram = await _build_diagram(app, project_id)
    if format == "svg":
        return diagram.svg, "image/svg+xml"
    try:
        import cairosvg
    except ImportError as exc:
        raise TopologyDiagramError("png_renderer_unavailable") from exc
    try:
        png = cairosvg.svg2png(bytestring=diagram.svg.encode("utf-8"), dpi=dpi)
    except Exception as exc:
        raise TopologyDiagramError("png_render_failed") from exc
    if len(png) > _PNG_MAX_BYTES:
        raise TopologyDiagramError("png_output_limit_exceeded")
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii"), "image/png"


async def export_topology_diagram(
    ctx: Context,
    output_path: StrictStr,
    format: StrictStr = "both",
    crop_x: StrictInt | None = None,
    crop_y: StrictInt | None = None,
    crop_width: StrictInt | None = None,
    crop_height: StrictInt | None = None,
    confirm: StrictBool = False,
    expected_plan_hmac_sha256: StrictStr | None = None,
) -> str:
    """Preview and confirm a bounded local SVG/PNG topology diagram export.

    ``output_path`` is a safe extensionless path stem beneath
    ``GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS``. ``format`` accepts ``svg``,
    ``png`` or ``both``. Crop coordinates and dimensions must be provided
    together. Review the bounded preview and repeat with its exact HMAC to
    create new files without overwriting existing destinations.
    """
    from context import validate_current_project

    app = ctx.request_context.lifespan_context
    if type(confirm) is not bool:
        return _diagram_export_json(
            {
                "status": "invalid_request",
                "failure_category": "topology_export_invalid_confirmation",
                "message": "confirm must be a boolean.",
            }
        )
    if not isinstance(format, str) or format not in {"svg", "png", "both"}:
        return _diagram_export_json(
            {
                "status": "invalid_request",
                "failure_category": "topology_export_unsupported_format",
                "message": "Choose format='svg', 'png', or 'both'.",
            }
        )
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        return _diagram_export_json(
            {
                "status": "invalid_request",
                "failure_category": "topology_export_invalid_output_path",
                "message": "Choose a safe extensionless filename beneath an allowed export directory.",
            }
        )
    try:
        roots = _load_diagram_export_roots()
        target = _resolve_diagram_export_target(output_path, format, roots)
    except _DiagramDestinationExists as exc:
        return _diagram_export_json(
            {
                "status": "destination_exists",
                "message": "The selected diagram destination already exists; files are never overwritten.",
                "file_name": exc.filename,
                "destination_path_returned": False,
            }
        )
    except PermissionError:
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_allowlist_blocked",
                "message": (
                    "Diagram export is disabled or the destination is outside its configured "
                    "directory allowlist."
                ),
                "next_action": (
                    f"Configure {_EXPORT_ALLOWED_DIRS_ENV} with an existing local directory "
                    "and choose a new filename inside it."
                ),
                "destination_path_returned": False,
            }
        )
    except Exception:
        return _diagram_export_json(
            {
                "status": "invalid_request",
                "failure_category": "topology_export_invalid_output_path",
                "message": "The selected diagram destination could not be validated.",
            }
        )

    try:
        validation_error = await asyncio.wait_for(
            validate_current_project(
                app,
                max_response_bytes=_PROJECT_BODY_MAX_BYTES,
                max_records=_PROJECTS_MAX_COUNT,
            ),
            timeout=_REQUEST_TIMEOUT_SECONDS,
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        validation_error = "unavailable"
    if validation_error:
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_project_context_unavailable",
                "message": "Select one open GNS3 project before exporting its topology diagram.",
                "destination_path_returned": False,
            }
        )
    project_id = app.current_project_id
    if not isinstance(project_id, str):
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_project_context_unavailable",
                "message": "Select one open GNS3 project before exporting its topology diagram.",
                "destination_path_returned": False,
            }
        )

    crop = {
        "x": crop_x,
        "y": crop_y,
        "width": crop_width,
        "height": crop_height,
    }
    try:
        diagram = await _build_diagram(
            app,
            project_id,
            crop_x=crop_x,
            crop_y=crop_y,
            crop_width=crop_width,
            crop_height=crop_height,
        )
        svg_bytes = diagram.svg.encode("utf-8")
        png_bytes: bytes | None = None
        png_unavailable = False
        if format in {"png", "both"}:
            try:
                import cairosvg
            except ImportError:
                if format == "png":
                    return _diagram_export_json(
                        {
                            "status": "failed",
                            "failure_category": "topology_export_render_failed",
                            "error_code": "png_renderer_unavailable",
                            "message": "PNG rendering is unavailable in this MCP installation.",
                            "project_id": project_id,
                            "format": format,
                            "files_created": [],
                            "files_not_created": [path.name for path in target.outputs.values()],
                            "destination_path_returned": False,
                        }
                    )
                png_unavailable = True
            else:
                try:
                    png_bytes = cairosvg.svg2png(bytestring=svg_bytes)
                except Exception as exc:
                    raise TopologyDiagramError("png_render_failed") from exc
                if len(png_bytes) > _PNG_MAX_BYTES:
                    raise TopologyDiagramError("png_output_limit_exceeded")
    except asyncio.CancelledError:
        raise
    except TopologyDiagramError as exc:
        return _diagram_export_json(
            {
                "status": "failed",
                "failure_category": "topology_export_render_failed",
                "error_code": exc.code,
                "message": "The complete topology diagram could not be generated within its limits.",
                "project_id": project_id,
                "format": format,
                "files_created": [],
                "files_not_created": [path.name for path in target.outputs.values()],
                "destination_path_returned": False,
            }
        )
    except Exception:
        return _diagram_export_json(
            {
                "status": "failed",
                "failure_category": "topology_export_render_failed",
                "error_code": "renderer_failed",
                "message": "The topology diagram could not be generated.",
                "project_id": project_id,
                "format": format,
                "files_created": [],
                "files_not_created": [path.name for path in target.outputs.values()],
                "destination_path_returned": False,
            }
        )

    if app.current_project_id != project_id:
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_project_context_changed",
                "message": "The selected project changed during rendering; no files were created.",
                "destination_path_returned": False,
            }
        )

    plan = _diagram_export_plan(
        project_id=project_id,
        format=format,
        crop=crop,
        target=target,
        diagram=diagram,
        svg_bytes=svg_bytes,
        png_bytes=png_bytes,
        png_unavailable=png_unavailable,
    )
    fingerprint = _diagram_export_fingerprint(plan)
    if not confirm:
        return _diagram_export_json(
            _diagram_export_public_plan(
                plan,
                status="ready_for_confirmation",
                message="Review the project, output basenames, bounds, sizes and hashes, then confirm.",
                fingerprint=fingerprint,
                confirmation_required=True,
            )
        )
    if (
        not isinstance(expected_plan_hmac_sha256, str)
        or _EXPORT_HASH_TEXT.fullmatch(expected_plan_hmac_sha256) is None
    ):
        return _diagram_export_json(
            _diagram_export_public_plan(
                plan,
                status="confirmation_required",
                message="No file was created; provide the exact 64-character preview fingerprint.",
                fingerprint=fingerprint,
                confirmation_required=True,
            )
        )
    expected_fingerprint = expected_plan_hmac_sha256.casefold()
    if not hmac.compare_digest(fingerprint, expected_fingerprint):
        return _diagram_export_json(
            _diagram_export_public_plan(
                plan,
                status="plan_changed",
                message="Project, render output, format, crop or destination changed after preview.",
                fingerprint=fingerprint,
                confirmation_required=True,
            )
        )

    try:
        roots = _load_diagram_export_roots()
        rechecked_target = _resolve_diagram_export_target(output_path, format, roots)
    except _DiagramDestinationExists as exc:
        return _diagram_export_json(
            {
                "status": "destination_exists",
                "message": "The destination appeared during confirmation; no existing file was overwritten.",
                "file_name": exc.filename,
                "destination_path_returned": False,
            }
        )
    except PermissionError:
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_allowlist_blocked",
                "message": "The configured directory allowlist changed; no file was created.",
                "destination_path_returned": False,
            }
        )
    except Exception:
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_destination_recheck_failed",
                "message": "The destination could not be revalidated; no file was created.",
                "destination_path_returned": False,
            }
        )
    if (
        str(rechecked_target.stem) != plan["destination_identity"]
        or rechecked_target.root_index != plan["root_index"]
        or str(rechecked_target.root) != plan["root_identity"]
    ):
        updated_plan = _diagram_export_plan(
            project_id=project_id,
            format=format,
            crop=crop,
            target=rechecked_target,
            diagram=diagram,
            svg_bytes=svg_bytes,
            png_bytes=png_bytes,
            png_unavailable=png_unavailable,
        )
        return _diagram_export_json(
            _diagram_export_public_plan(
                updated_plan,
                status="plan_changed",
                message="The configured allowlist or destination changed after preview.",
                fingerprint=_diagram_export_fingerprint(updated_plan),
                confirmation_required=True,
            )
        )
    if app.current_project_id != project_id:
        return _diagram_export_json(
            {
                "status": "blocked",
                "failure_category": "topology_export_project_context_changed",
                "message": "The selected project changed during confirmation; no files were created.",
                "destination_path_returned": False,
            }
        )

    from mutation_policy import MutationPolicyError, ensure_mutations_allowed

    try:
        ensure_mutations_allowed("local topology diagram export")
    except MutationPolicyError:
        return _diagram_export_json(
            {
                **_diagram_export_public_plan(
                    plan,
                    status="blocked",
                    message="The mutation policy blocked local diagram publication.",
                    fingerprint=fingerprint,
                    confirmation_required=False,
                ),
                "failure_category": "topology_export_mutation_blocked",
            }
        )
    except ValueError:
        return _diagram_export_json(
            {
                **_diagram_export_public_plan(
                    plan,
                    status="blocked",
                    message="The mutation policy configuration is invalid; no files were created.",
                    fingerprint=fingerprint,
                    confirmation_required=False,
                ),
                "failure_category": "topology_export_mutation_policy_invalid",
            }
        )

    files_to_publish: list[tuple[str, Path, bytes]] = []
    if svg_bytes and "svg" in rechecked_target.outputs:
        files_to_publish.append(("svg", rechecked_target.outputs["svg"], svg_bytes))
    if png_bytes is not None and "png" in rechecked_target.outputs:
        files_to_publish.append(("png", rechecked_target.outputs["png"], png_bytes))
    publication = _publish_diagram_files(files_to_publish)
    file_records = {item["file_name"]: item for item in plan["files"]}
    created_names = publication["files_created"]
    created_files = [file_records[name] for name in created_names if name in file_records]
    files_not_created = publication["files_not_created"] + plan["unavailable_file_names"]
    if publication.get("failure_category") == "topology_export_destination_exists" and not created_files:
        return _diagram_export_json(
            {
                "status": "destination_exists",
                "message": "A destination appeared before publication; no existing file was overwritten.",
                "file_name": (
                    files_not_created[0]
                    if files_not_created
                    else next(iter(rechecked_target.outputs.values())).name
                ),
                "destination_path_returned": False,
            }
        )
    if publication.get("failure_category"):
        status = "partial" if created_files else "failed"
        message = (
            "Some diagram files were published; the remaining destinations were left untouched."
            if created_files
            else "No diagram files were published; inspect the selected directory before retrying."
        )
    elif plan["unavailable_formats"]:
        status = "partial"
        message = "The available diagram format was published; PNG rendering is unavailable."
    else:
        status = "created"
        message = "The reviewed topology diagram files were published without overwriting existing files."
    result = {
        "status": status,
        "message": message,
        "project_id": project_id,
        "format": format,
        "files_created": created_files,
        "files_not_created": files_not_created,
        "unavailable_formats": plan["unavailable_formats"],
        "unavailable_file_names": plan["unavailable_file_names"],
        "png_renderer_unavailable": plan["png_renderer_unavailable"],
        "warning": _EXPORT_PNG_WARNING if plan["png_renderer_unavailable"] else None,
        "bounds": plan["bounds"],
        "nodes_count": plan["nodes_count"],
        "links_count": plan["links_count"],
        "drawings_count": plan["drawings_count"],
        "omitted_symbol_count": plan["omitted_symbol_count"],
        "destination_path_returned": False,
        "existing_files_overwritten": False,
        "allowlist_root_index": plan["root_index"],
        "max_svg_bytes": _SVG_MAX_BYTES,
        "max_png_bytes": _PNG_MAX_BYTES,
        "deadline_seconds": _DEADLINE_SECONDS,
        "plan_hmac_sha256": fingerprint,
    }
    if publication.get("failure_category"):
        result["failure_category"] = publication["failure_category"]
        result["error_type"] = publication["error_type"]
    return _diagram_export_json(result)
