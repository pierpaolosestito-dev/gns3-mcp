"""Bounded, shared renderer for GNS3 topology resources and local exports."""

from __future__ import annotations

import asyncio
import base64
import html
import json
import math
import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from fastmcp import Context
from pydantic import StrictInt

_PROJECT_BODY_MAX_BYTES = 1024 * 1024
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
    output_path: str,
    format: str = "both",
    crop_x: StrictInt | None = None,
    crop_y: StrictInt | None = None,
    crop_width: StrictInt | None = None,
    crop_height: StrictInt | None = None,
) -> str:
    """Generate a complete topology and write requested SVG/PNG files locally.

    ``output_path`` is the shared path without extension. ``format`` accepts
    ``svg``, ``png`` or ``both``. Crop coordinates and dimensions must be
    provided together; if omitted, the viewport is fitted to the topology.
    The result is a JSON status with generated file paths and diagram bounds.
    """
    import logging

    from main import validate_current_project
    from mutation_policy import ensure_mutations_allowed

    app = ctx.request_context.lifespan_context
    validation_error = await validate_current_project(app)
    if validation_error:
        return validation_error
    if not isinstance(format, str) or format not in {"svg", "png", "both"}:
        return json.dumps(
            {"status": "error", "error": "unsupported_format"}, separators=(",", ":")
        )
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        return json.dumps(
            {"status": "error", "error": "invalid_output_path"}, separators=(",", ":")
        )
    ensure_mutations_allowed("local topology diagram export")

    try:
        diagram = await _build_diagram(
            app,
            app.current_project_id,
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
                    return json.dumps(
                        {
                            "status": "error",
                            "error": "png_renderer_unavailable",
                            "files_created": [],
                        },
                        separators=(",", ":"),
                    )
                png_unavailable = True
            else:
                try:
                    png_bytes = cairosvg.svg2png(bytestring=svg_bytes)
                except Exception as exc:
                    raise TopologyDiagramError("png_render_failed") from exc
                if len(png_bytes) > _PNG_MAX_BYTES:
                    raise TopologyDiagramError("png_output_limit_exceeded")

        from uuid import uuid4

        paths: list[tuple[Path, bytes]] = []
        if format in {"svg", "both"}:
            paths.append((Path(f"{output_path}.svg"), svg_bytes))
        if format in {"png", "both"} and png_bytes is not None:
            paths.append((Path(f"{output_path}.png"), png_bytes))
        temporary: list[tuple[Path, Path]] = []
        try:
            for destination, data in paths:
                staged = destination.with_name(
                    f".{destination.name}.{uuid4().hex}.gns3-mcp-tmp"
                )
                temporary.append((staged, destination))
                staged.write_bytes(data)
            for staged, destination in temporary:
                staged.replace(destination)
        finally:
            for staged, _destination in temporary:
                try:
                    staged.unlink(missing_ok=True)
                except OSError:
                    logging.getLogger(__name__).debug("Could not remove a staged diagram file")

        return json.dumps(
            {
                "status": "ok",
                "message": "Topology diagram exported successfully",
                "files_created": [str(destination) for destination, _data in paths],
                "bounds": diagram.bounds,
                "nodes_count": diagram.nodes_count,
                "links_count": diagram.links_count,
                "drawings_count": diagram.drawings_count,
                "omitted_symbol_count": diagram.omitted_symbols,
                "warning": "PNG renderer unavailable; only SVG was written."
                if png_unavailable
                else None,
            },
            separators=(",", ":"),
        )
    except asyncio.CancelledError:
        raise
    except TopologyDiagramError as exc:
        return json.dumps(
            {
                "status": "error",
                "error": exc.code,
                "message": "The complete topology diagram could not be generated within its limits.",
                "files_created": [],
            },
            separators=(",", ":"),
        )
    except Exception:
        return json.dumps(
            {
                "status": "error",
                "error": "diagram_export_failed",
                "message": "The topology diagram could not be published.",
                "files_created": [],
            },
            separators=(",", ":"),
        )
