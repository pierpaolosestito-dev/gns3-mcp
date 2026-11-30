"""Confirmed drawing plans with SVG validation and post-mutation reconciliation."""

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import xml.etree.ElementTree as ET
from typing import Any
from uuid import UUID

from batch_models import MAX_DRAWING_BATCH_OPERATIONS
from export_tools import create_ellipse_svg, create_line_svg, create_rectangle_svg, create_text_svg
from operation_receipts import active_operation_receipt

_DRAWING_PLAN_KEY = secrets.token_bytes(32)
_MAX_DRAWING_BATCH = MAX_DRAWING_BATCH_OPERATIONS
_MAX_SVG_BYTES = 256 * 1024
_MAX_TEXT_CHARS = 8192
_MAX_DRAWING_PROJECT_RECORDS = 20_000
_MAX_DRAWING_RECORDS = 20_000
_DRAWING_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_DRAWING_LOCK_MAX_BYTES = 4 * 1024
_DRAWING_SNAPSHOT_TIMEOUT_SECONDS = 60.0
_DRAWING_EXECUTION_TIMEOUT_SECONDS = 900.0
_DRAWING_REQUEST_TIMEOUT_SECONDS = 10.0
_DRAWING_MUTATION_RESPONSE_MAX_BYTES = 512 * 1024
_DRAWING_OUTPUT_MAX_BYTES = 1024 * 1024
_SVG_NS = "http://www.w3.org/2000/svg"
_NUMBER = r"[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?"
_NUMBER_RE = re.compile(rf"^{_NUMBER}$")
_NUMBER_LIST_RE = re.compile(rf"^{_NUMBER}(?:[\s,]+{_NUMBER})*$")
_PATH_RE = re.compile(r"^[MmZzLlHhVvCcSsQqTtAaEe0-9+.,\-\s]+$")
_COLOR_RE = re.compile(r"^(?:#[0-9A-Fa-f]{3,4}|#[0-9A-Fa-f]{6}|#[0-9A-Fa-f]{8}|[A-Za-z]{1,32})$")
_FONT_RE = re.compile(r"^[A-Za-z0-9 _,-]{1,64}$")
_ELEMENT_ATTRIBUTES = {
    "svg": {"width", "height", "viewBox", "preserveAspectRatio", "version"},
    "g": {"transform", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity",
          "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset", "font-family",
          "font-size", "font-style", "font-weight", "text-anchor", "dominant-baseline"},
    "rect": {"x", "y", "width", "height", "rx", "ry", "fill", "fill-opacity", "fill-rule", "stroke",
             "stroke-width", "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
             "stroke-dashoffset", "transform"},
    "circle": {"cx", "cy", "r", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
               "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
               "stroke-dashoffset", "transform"},
    "ellipse": {"cx", "cy", "rx", "ry", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
                "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
                "stroke-dashoffset", "transform"},
    "line": {"x1", "y1", "x2", "y2", "stroke", "stroke-width", "stroke-opacity", "stroke-linecap",
             "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset", "transform"},
    "polyline": {"points", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
                 "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
                 "stroke-dashoffset", "transform"},
    "polygon": {"points", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
                "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
                "stroke-dashoffset", "transform"},
    "path": {"d", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity",
             "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset", "transform"},
    "text": {"x", "y", "dx", "dy", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
             "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
             "stroke-dashoffset", "font-family", "font-size", "font-style", "font-weight",
             "text-anchor", "dominant-baseline", "transform"},
    "tspan": {"x", "y", "dx", "dy", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
              "stroke-opacity", "font-family", "font-size", "font-style", "font-weight",
              "text-anchor", "dominant-baseline"},
}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _fingerprint(value: Any) -> str:
    return hmac.new(_DRAWING_PLAN_KEY, _canonical_json(value).encode("utf-8"), hashlib.sha256).hexdigest()


def _svg_summary(svg: str) -> dict[str, Any]:
    return {"sha256": hashlib.sha256(svg.encode("utf-8")).hexdigest(), "bytes": len(svg.encode("utf-8"))}


def _safe_svg_number(name: str, value: str) -> None:
    if not _NUMBER_RE.fullmatch(value):
        raise ValueError(f"SVG attribute {name!r} must be a plain finite number")
    number = float(value)
    if not (-1000000 <= number <= 1000000):
        raise ValueError(f"SVG attribute {name!r} is outside the supported range")


def _safe_svg_numeric_tokens(name: str, value: str, maximum_tokens: int = 4096) -> None:
    tokens = re.findall(_NUMBER, value)
    if not tokens or len(tokens) > maximum_tokens:
        raise ValueError(f"SVG attribute {name!r} has too many or too few numeric values")
    if any(not (-1000000 <= float(token) <= 1000000) for token in tokens):
        raise ValueError(f"SVG attribute {name!r} contains an out-of-range number")


def _validate_svg(svg: Any) -> dict[str, Any]:
    if not isinstance(svg, str) or not svg.strip():
        raise ValueError("SVG must be a non-empty string")
    encoded = svg.encode("utf-8")
    if len(encoded) > _MAX_SVG_BYTES:
        raise ValueError(f"SVG exceeds the {_MAX_SVG_BYTES}-byte limit")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", svg, re.IGNORECASE):
        raise ValueError("SVG document types and entities are not supported")
    if re.search(r"<\?(?!xml(?:\s|\?>))", svg, re.IGNORECASE):
        raise ValueError("SVG processing instructions and external stylesheets are not supported")
    try:
        root = ET.fromstring(svg)
    except (ET.ParseError, ValueError) as exc:
        raise ValueError("SVG is not well-formed XML") from exc

    def local_name(tag: str) -> str:
        if tag.startswith("{"):
            namespace, _, name = tag[1:].partition("}")
            if namespace != _SVG_NS:
                raise ValueError("Only the standard SVG XML namespace is supported")
            return name
        if ":" in tag:
            raise ValueError("Prefixed XML namespaces are not supported")
        return tag

    if local_name(root.tag) != "svg":
        raise ValueError("SVG document root must be <svg>")
    elements = 0
    text_chars = 0

    def visit(element: ET.Element, depth: int) -> None:
        nonlocal elements, text_chars
        elements += 1
        if elements > 2048 or depth > 32:
            raise ValueError("SVG has too many elements or excessive nesting")
        name = local_name(element.tag)
        if name not in _ELEMENT_ATTRIBUTES:
            raise ValueError(f"SVG element <{name}> is outside the supported safe subset")
        allowed = _ELEMENT_ATTRIBUTES[name]
        for raw_name, value in element.attrib.items():
            attribute = local_name(raw_name)
            if attribute not in allowed:
                raise ValueError(f"SVG attribute {attribute!r} is outside the supported safe subset")
            if attribute in {"x", "y", "z", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry",
                             "width", "height", "stroke-width", "stroke-dashoffset", "font-size", "dx", "dy"}:
                _safe_svg_number(attribute, value)
                if attribute in {"r", "rx", "ry", "width", "height", "stroke-width", "font-size"} and float(value) < 0:
                    raise ValueError(f"SVG attribute {attribute!r} cannot be negative")
            elif attribute in {"fill", "stroke"}:
                if not _COLOR_RE.fullmatch(value):
                    raise ValueError(f"SVG {attribute} must be a named or hexadecimal color")
            elif attribute in {"fill-opacity", "stroke-opacity"}:
                _safe_svg_number(attribute, value)
                if not 0 <= float(value) <= 1:
                    raise ValueError(f"SVG {attribute} must be between 0 and 1")
            elif attribute == "viewBox":
                if not _NUMBER_LIST_RE.fullmatch(value) or len(re.findall(_NUMBER, value)) != 4:
                    raise ValueError("SVG viewBox must contain four numeric values")
                _safe_svg_numeric_tokens(attribute, value, maximum_tokens=4)
                view_box = [float(token) for token in re.findall(_NUMBER, value)]
                if view_box[2] <= 0 or view_box[3] <= 0:
                    raise ValueError("SVG viewBox width and height must be positive")
            elif attribute == "points":
                if len(value) > 65536 or not _NUMBER_LIST_RE.fullmatch(value):
                    raise ValueError("SVG points must contain a bounded list of numeric coordinates")
                _safe_svg_numeric_tokens(attribute, value)
            elif attribute == "d":
                if len(value) > 65536 or not _PATH_RE.fullmatch(value):
                    raise ValueError("SVG path data contains unsupported syntax or exceeds its limit")
                _safe_svg_numeric_tokens(attribute, value)
            elif attribute == "transform":
                transform_re = re.compile(
                    rf"^(?:\s*(?:matrix|translate|scale|rotate|skewX|skewY)\s*\(\s*{_NUMBER}"
                    rf"(?:[\s,]+{_NUMBER})*\s*\)\s*)+$"
                )
                if len(value) > 2048 or not transform_re.fullmatch(value):
                    raise ValueError("SVG transform contains unsupported syntax")
                _safe_svg_numeric_tokens(attribute, value, maximum_tokens=128)
            elif attribute == "preserveAspectRatio":
                if not re.fullmatch(r"(?:none|x(?:Min|Mid|Max)Y(?:Min|Mid|Max))(?:\s+(?:meet|slice))?", value):
                    raise ValueError("SVG preserveAspectRatio value is unsupported")
            elif attribute == "version":
                if value not in {"1.0", "1.1"}:
                    raise ValueError("SVG version must be 1.0 or 1.1")
            elif attribute == "stroke-linecap":
                if value not in {"butt", "round", "square"}:
                    raise ValueError("SVG stroke-linecap value is unsupported")
            elif attribute == "stroke-linejoin":
                if value not in {"miter", "round", "bevel"}:
                    raise ValueError("SVG stroke-linejoin value is unsupported")
            elif attribute == "stroke-dasharray":
                if value != "none" and (len(value) > 2048 or not _NUMBER_LIST_RE.fullmatch(value)):
                    raise ValueError("SVG stroke-dasharray contains unsupported syntax")
                if value != "none":
                    _safe_svg_numeric_tokens(attribute, value, maximum_tokens=128)
                    if any(float(token) < 0 for token in re.findall(_NUMBER, value)):
                        raise ValueError("SVG stroke-dasharray values cannot be negative")
            elif attribute == "fill-rule":
                if value not in {"nonzero", "evenodd"}:
                    raise ValueError("SVG fill-rule value is unsupported")
            elif attribute == "font-family":
                if not _FONT_RE.fullmatch(value):
                    raise ValueError("SVG font-family contains unsupported characters")
            elif attribute == "font-weight":
                if value not in {"normal", "bold", "100", "200", "300", "400", "500", "600", "700", "800", "900"}:
                    raise ValueError("SVG font-weight value is unsupported")
            elif attribute == "font-style":
                if value not in {"normal", "italic", "oblique"}:
                    raise ValueError("SVG font-style value is unsupported")
            elif attribute == "text-anchor":
                if value not in {"start", "middle", "end"}:
                    raise ValueError("SVG text-anchor value is unsupported")
            elif attribute == "dominant-baseline":
                if value not in {"auto", "middle", "central", "hanging", "text-before-edge", "text-after-edge"}:
                    raise ValueError("SVG dominant-baseline value is unsupported")
        if element.text:
            text_chars += len(element.text)
        if element.tail:
            text_chars += len(element.tail)
        if text_chars > _MAX_TEXT_CHARS:
            raise ValueError("SVG text content exceeds the supported limit")
        for child in list(element):
            visit(child, depth + 1)

    visit(root, 0)
    width = root.attrib.get("width")
    height = root.attrib.get("height")
    if width is None or height is None:
        raise ValueError("SVG root must declare numeric width and height")
    _safe_svg_number("width", width)
    _safe_svg_number("height", height)
    if float(width) <= 0 or float(height) <= 0:
        raise ValueError("SVG width and height must be positive")
    return {"bytes": len(encoded), "elements": elements, "text_chars": text_chars}


def _integer(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _color(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _COLOR_RE.fullmatch(value):
        raise ValueError(f"{name} must be a named or hexadecimal color")
    return value


def _json_output(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, indent=2)
    if len(encoded.encode("utf-8")) <= _DRAWING_OUTPUT_MAX_BYTES:
        return encoded
    fallback: dict[str, Any] = {
        "status": "output_over_limit",
        "dry_run": payload.get("dry_run", True),
        "message": "Drawing output exceeded the supported byte limit; inspect the project and request a fresh preview.",
        "output_byte_limit": _DRAWING_OUTPUT_MAX_BYTES,
    }
    fingerprint = payload.get("plan_sha256")
    if isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        fallback["plan_sha256"] = fingerprint
    return json.dumps(fallback, indent=2)


def _build_create_payload(spec: dict[str, Any]) -> tuple[dict[str, Any], str, dict[str, Any]]:
    if not isinstance(spec, dict):
        raise ValueError("Each drawing definition must be an object")
    allowed = {
        "drawing_type", "x", "y", "z", "width", "height", "rx", "ry", "fill_color",
        "border_color", "border_width", "x2", "y2", "text", "font_size", "font_weight",
        "font_family", "color",
    }
    unknown = set(spec) - allowed
    if unknown:
        raise ValueError("Drawing definition contains unsupported fields")
    kind = spec.get("drawing_type")
    if not isinstance(kind, str) or kind.lower() not in {"rectangle", "ellipse", "line", "text"}:
        raise ValueError("drawing_type must be rectangle, ellipse, line, or text")
    kind = kind.lower()
    common_fields = {"drawing_type", "x", "y", "z"}
    type_fields = {
        "rectangle": {"width", "height", "fill_color", "border_color", "border_width"},
        "ellipse": {"rx", "ry", "fill_color", "border_color", "border_width"},
        "line": {"x2", "y2", "color", "border_width"},
        "text": {"text", "font_size", "font_weight", "font_family", "color"},
    }[kind]
    if any(key not in common_fields | type_fields and value is not None for key, value in spec.items()):
        raise ValueError(f"Drawing type {kind!r} contains parameters for another type")
    x = _integer(spec.get("x"), "x", -1000000, 1000000)
    y = _integer(spec.get("y"), "y", -1000000, 1000000)
    z = _integer(spec.get("z", 0), "z", -100000, 100000)
    fill = _color(spec.get("fill_color", "#ffffff"), "fill_color")
    border = _color(spec.get("border_color", "#000000"), "border_color")
    border_width = _integer(spec.get("border_width", 2), "border_width", 0, 1000)
    safe_spec: dict[str, Any] = {"drawing_type": kind, "x": x, "y": y, "z": z}
    if kind == "rectangle":
        width = _integer(spec.get("width"), "width", 1, 100000)
        height = _integer(spec.get("height"), "height", 1, 100000)
        svg = create_rectangle_svg(width, height, fill, border, border_width)
        safe_spec.update(width=width, height=height)
    elif kind == "ellipse":
        rx = _integer(spec.get("rx"), "rx", 1, 50000)
        ry = _integer(spec.get("ry"), "ry", 1, 50000)
        svg = create_ellipse_svg(rx, ry, fill, border, border_width)
        safe_spec.update(rx=rx, ry=ry)
    elif kind == "line":
        x2 = _integer(spec.get("x2"), "x2", -100000, 100000)
        y2 = _integer(spec.get("y2"), "y2", -100000, 100000)
        if border_width < 1:
            raise ValueError("Line border_width must be at least 1")
        svg = create_line_svg(x2, y2, _color(spec.get("color", "#000000"), "color"), border_width)
        safe_spec.update(x2=x2, y2=y2)
    else:
        text = spec.get("text")
        if not isinstance(text, str) or not text or len(text) > _MAX_TEXT_CHARS:
            raise ValueError(f"text must contain 1 to {_MAX_TEXT_CHARS} characters")
        font_size = _integer(spec.get("font_size", 10), "font_size", 1, 1000)
        font_weight = spec.get("font_weight", "normal")
        font_family = spec.get("font_family", "TypeWriter")
        if font_weight not in {"normal", "bold"}:
            raise ValueError("font_weight must be normal or bold")
        if not isinstance(font_family, str) or not _FONT_RE.fullmatch(font_family):
            raise ValueError("font_family contains unsupported characters")
        text_color = _color(spec.get("color", "#000000"), "color")
        svg = create_text_svg(text, font_size, font_weight, font_family, text_color)
        safe_spec.update(text_chars=len(text), font_size=font_size, font_weight=font_weight, font_family=font_family)
    _validate_svg(svg)
    payload = {"x": x, "y": y, "z": z, "svg": svg, "rotation": 0}
    summary = {key: value for key, value in safe_spec.items() if key != "text"}
    summary.update(svg=_svg_summary(svg))
    if kind == "text":
        summary["text_chars"] = len(spec["text"])
    return payload, kind, summary


def _validate_update_payload(values: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(values, dict) or not values:
        raise ValueError("Update requires at least one supported field")
    allowed = {"x", "y", "z", "rotation", "svg", "locked"}
    if set(values) - allowed:
        raise ValueError("Update contains unsupported fields")
    result: dict[str, Any] = {}
    for key in ("x", "y"):
        if key in values:
            result[key] = _integer(values[key], key, -1000000, 1000000)
    if "z" in values:
        result["z"] = _integer(values["z"], "z", -100000, 100000)
    if "rotation" in values:
        result["rotation"] = _integer(values["rotation"], "rotation", -359, 360)
    if "locked" in values:
        if not isinstance(values["locked"], bool):
            raise ValueError("locked must be a boolean")
        result["locked"] = values["locked"]
    if "svg" in values:
        _validate_svg(values["svg"])
        result["svg"] = values["svg"]
    return result


async def _read_snapshot(
    gns3: Any, project_id: str, *, deadline: float | None = None
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    snapshot_deadline = loop.time() + _DRAWING_SNAPSHOT_TIMEOUT_SECONDS
    if deadline is not None:
        snapshot_deadline = min(snapshot_deadline, deadline)

    async def bounded_read(awaitable_factory: Any) -> Any:
        remaining = snapshot_deadline - loop.time()
        if remaining <= 0:
            raise asyncio.TimeoutError("Drawing snapshot deadline expired")
        return await asyncio.wait_for(awaitable_factory(), timeout=remaining)

    try:
        normalized_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Project ID must be a UUID") from exc
    projects = await bounded_read(
        lambda: gns3.get_projects(max_response_bytes=_DRAWING_INVENTORY_MAX_BYTES)
    )
    if not isinstance(projects, list):
        raise ValueError("GNS3 project inventory is incomplete")
    if len(projects) > _MAX_DRAWING_PROJECT_RECORDS:
        raise ValueError("GNS3 project inventory exceeds the drawing planner record limit")
    matches = []
    for project in projects:
        if not isinstance(project, dict) or not isinstance(project.get("project_id"), str):
            raise ValueError("GNS3 project inventory contains an invalid record")
        try:
            if str(UUID(project["project_id"])) == normalized_id:
                matches.append(project)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("GNS3 project inventory contains an invalid project ID") from exc
    if len(matches) != 1:
        raise ValueError("Target project is missing or ambiguous in GNS3 inventory")
    project = matches[0]
    if not isinstance(project.get("name"), str) or not isinstance(project.get("status"), str):
        raise ValueError("Target project state is incomplete")
    locked = await bounded_read(
        lambda: gns3.get_project_locked(
            normalized_id, max_response_bytes=_DRAWING_LOCK_MAX_BYTES
        )
    )
    if not isinstance(locked, bool):
        raise ValueError("Target project lock state is incomplete")
    project_state = {
        "project_id": normalized_id,
        "name": project["name"],
        "path": project.get("path"),
        "status": project["status"],
        "locked": locked,
    }
    drawings = await bounded_read(
        lambda: gns3.get_drawings(
            normalized_id, max_response_bytes=_DRAWING_INVENTORY_MAX_BYTES
        )
    )
    if not isinstance(drawings, list):
        raise ValueError("Drawing inventory is incomplete")
    if len(drawings) > _MAX_DRAWING_RECORDS:
        raise ValueError("Drawing inventory exceeds the planner record limit")
    normalized_drawings: list[dict[str, Any]] = []
    ids: set[str] = set()
    for drawing in drawings:
        if (
            not isinstance(drawing, dict)
            or not isinstance(drawing.get("drawing_id"), str)
            or not isinstance(drawing.get("svg"), str)
            or isinstance(drawing.get("x"), bool)
            or not isinstance(drawing.get("x"), int)
            or isinstance(drawing.get("y"), bool)
            or not isinstance(drawing.get("y"), int)
        ):
            raise ValueError("Drawing inventory contains an incomplete record")
        try:
            drawing_id = str(UUID(drawing["drawing_id"]))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Drawing inventory contains an invalid drawing ID") from exc
        if drawing_id in ids:
            raise ValueError("Drawing inventory contains duplicate IDs")
        if drawing.get("project_id") not in (None, normalized_id):
            raise ValueError("Drawing inventory contains a record from another project")
        record = dict(drawing)
        record["drawing_id"] = drawing_id
        record.setdefault("z", 0)
        if record.get("rotation") is None:
            record["rotation"] = 0
        if record.get("locked") is None:
            record["locked"] = False
        _canonical_json(record)
        ids.add(drawing_id)
        normalized_drawings.append(record)
    normalized_drawings.sort(key=lambda item: item["drawing_id"])
    snapshot = {"project": project_state, "drawings": normalized_drawings}
    _canonical_json(snapshot)
    if loop.time() >= snapshot_deadline:
        raise asyncio.TimeoutError("Drawing snapshot deadline expired during validation")
    return snapshot


def _snapshot_fingerprint(snapshot: dict[str, Any]) -> str:
    return _fingerprint(snapshot)


def _drawing_by_id(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {drawing["drawing_id"]: drawing for drawing in snapshot["drawings"]}


def _drawing_summary(drawing: dict[str, Any]) -> dict[str, Any]:
    return {
        "drawing_id": drawing["drawing_id"],
        "x": drawing["x"],
        "y": drawing["y"],
        "z": drawing.get("z", 0),
        "rotation": drawing.get("rotation", 0),
        "locked": drawing.get("locked", False),
        "svg": _svg_summary(drawing["svg"]),
    }


def _build_plan(
    gns3: Any,
    snapshot: dict[str, Any],
    action: str,
    request: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    blockers: list[str] = []
    project = snapshot["project"]
    if project["status"] != "opened":
        blockers.append("Drawing mutations require the target project to be open.")
    if project["locked"] is not False:
        blockers.append("Drawing mutations require the project lock state to be observed as unlocked.")
    existing = _drawing_by_id(snapshot)
    operations: list[dict[str, Any]] = []
    safe_operations: list[dict[str, Any]] = []

    if action == "create":
        payload, kind, summary = _build_create_payload(request)
        operations.append({"action": "create", "payload": payload})
        safe_operations.append({"index": 0, "action": "create", "drawing_type": kind, **summary})
    elif action == "batch":
        specs = request.get("drawings")
        if not isinstance(specs, list) or not specs:
            raise ValueError("batch requires a non-empty drawings list")
        if len(specs) > _MAX_DRAWING_BATCH:
            raise ValueError(f"batch accepts at most {_MAX_DRAWING_BATCH} drawings")
        for index, spec in enumerate(specs):
            payload, kind, summary = _build_create_payload(spec)
            operations.append({"action": "create", "payload": payload})
            safe_operations.append({"index": index, "action": "create", "drawing_type": kind, **summary})
    elif action == "update":
        try:
            drawing_id = str(UUID(request.get("drawing_id", "")))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("drawing_id must be a UUID") from exc
        if drawing_id not in existing:
            blockers.append("The target drawing ID is not present in this project.")
        payload = _validate_update_payload(request.get("update", {}))
        if "svg" in payload:
            payload["svg_sha256"] = hashlib.sha256(payload["svg"].encode("utf-8")).hexdigest()
        operations.append({"action": "update", "drawing_id": drawing_id, "payload": payload})
        visible_payload = {
            key: value for key, value in payload.items() if key not in {"svg", "svg_sha256"}
        }
        if "svg" in payload:
            visible_payload["svg"] = _svg_summary(payload["svg"])
        safe_operations.append(
            {
                "index": 0,
                "action": "update",
                "drawing_id": drawing_id,
                "current": _drawing_summary(existing[drawing_id]) if drawing_id in existing else None,
                "fields": visible_payload,
            }
        )
    elif action == "delete":
        try:
            drawing_id = str(UUID(request.get("drawing_id", "")))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("drawing_id must be a UUID") from exc
        if drawing_id not in existing:
            blockers.append("The target drawing ID is not present in this project.")
        operations.append({"action": "delete", "drawing_id": drawing_id})
        safe_operations.append(
            {
                "index": 0,
                "action": "delete",
                "drawing_id": drawing_id,
                "current": _drawing_summary(existing[drawing_id]) if drawing_id in existing else None,
            }
        )
    else:
        raise ValueError("action must be create, update, delete, or batch")

    plan = {
        "operation": f"drawing.{action}",
        "server": getattr(gns3, "base_url", None),
        "project_id": project["project_id"],
        "snapshot": snapshot,
        "request": request,
        "operations": operations,
        "safe_operations": safe_operations,
    }
    return plan, blockers


def _preview(
    plan: dict[str, Any],
    plan_sha256: str,
    *,
    status: str = "preview",
    message: str | None = None,
    blockers: list[str] | None = None,
) -> str:
    project = plan["snapshot"]["project"]
    action = plan["operation"].split(".", 1)[1]
    return _json_output(
        {
            "status": status,
            "dry_run": True,
            "message": message,
            "target": {
                "server": plan["server"],
                "project_id": project["project_id"],
                "project_name": project["name"],
                "project_status": project["status"],
                "project_locked": project["locked"],
            },
            "action": action,
            "operations": plan["safe_operations"],
            "impact": {
                "existing_drawing_count": len(plan["snapshot"]["drawings"]),
                "operation_count": len(plan["operations"]),
                "execution_order": "Sequential; stop at the first failed or uncertain operation.",
            },
            "blockers": blockers or [],
            "warnings": [
                "SVG and text content are not returned; previews show their byte/character counts and fingerprints.",
                "The controller drawing endpoints have no ETag/If-Match; another client can still change state after the final read.",
                "Batch operations are separate REST requests with no rollback; completed operations remain applied after a later failure.",
                "The process-local HMAC confirmation expires when the MCP server restarts.",
            ],
            "plan_sha256": plan_sha256,
            "confirmation": {
                "required": True,
                "next_action": "Review this plan, then repeat the same drawing request with confirm=True and this exact expected_plan_sha256.",
            },
        }
    )


def _api_error(response: Any) -> bool:
    return isinstance(response, dict) and ("error" in response or response.get("success") is False)


def _record_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return _drawing_by_id(snapshot)


def _records_unchanged(
    before: dict[str, Any],
    after: dict[str, Any],
    excluded_id: str | None = None,
) -> bool:
    if before["project"] != after["project"]:
        return False
    before_map = _record_map(before)
    after_map = _record_map(after)
    if (set(before_map) - ({excluded_id} if excluded_id else set())) != (
        set(after_map) - ({excluded_id} if excluded_id else set())
    ):
        return False
    for drawing_id in set(before_map) & set(after_map):
        if drawing_id == excluded_id:
            continue
        if _fingerprint(before_map[drawing_id]) != _fingerprint(after_map[drawing_id]):
            return False
    return True


def _verify_delta(
    before: dict[str, Any],
    after: dict[str, Any],
    operation: dict[str, Any],
    response: Any,
) -> tuple[bool, str | None, str]:
    action = operation["action"]
    before_map = _record_map(before)
    after_map = _record_map(after)
    if before["project"] != after["project"]:
        return False, None, "Project state changed during the operation."
    if action == "create":
        added = set(after_map) - set(before_map)
        removed = set(before_map) - set(after_map)
        if removed or len(added) != 1:
            return False, None, "The observed drawing delta was not exactly one new drawing."
        new_id = next(iter(added))
        if not _records_unchanged(before, after, new_id):
            return False, new_id, "An existing drawing changed during the create."
        response_id = response.get("drawing_id") if isinstance(response, dict) else None
        if response_id is not None:
            try:
                if str(UUID(response_id)) != new_id:
                    return False, new_id, "The response drawing ID does not match the observed drawing."
            except (ValueError, TypeError, AttributeError):
                return False, new_id, "The response drawing ID is invalid."
        observed = after_map[new_id]
        if any(observed.get(key) != value for key, value in operation["payload"].items()):
            return False, new_id, "The created drawing does not match the confirmed payload."
        return True, new_id, "Exactly one drawing matching the confirmed payload is present."

    drawing_id = operation["drawing_id"]
    if action == "delete":
        if drawing_id in after_map or not _records_unchanged(before, after, drawing_id):
            return False, drawing_id, "The target was not the only drawing removed."
        return True, drawing_id, "The target drawing is absent and all other drawings are unchanged."

    if drawing_id not in before_map or drawing_id not in after_map:
        return False, drawing_id, "The target drawing is missing after the update."
    if not _records_unchanged(before, after, drawing_id):
        return False, drawing_id, "Another drawing or project state changed during the update."
    requested = {key: value for key, value in operation["payload"].items() if key != "svg_sha256"}
    if any(after_map[drawing_id].get(key) != value for key, value in requested.items()):
        return False, drawing_id, "The requested drawing fields were not observed after the update."
    for key, value in before_map[drawing_id].items():
        if key not in requested and after_map[drawing_id].get(key) != value:
            return False, drawing_id, "An unrequested drawing field changed during the update."
    return True, drawing_id, "Requested fields match the confirmed values; untouched fields are unchanged."


def _not_attempted(operations: list[dict[str, Any]], start: int, reason: str) -> list[dict[str, Any]]:
    return [
        {"index": index, "action": item["action"], "status": "not_attempted", "reason": reason}
        for index, item in enumerate(operations[start:], start=start)
    ]


async def drawing_plan_impl(
    gns3: Any,
    project_id: str | None,
    action: str,
    request: dict[str, Any],
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm, apply, and reconcile drawing CRUD or an ordered create batch."""
    if action not in {"create", "update", "delete", "batch"}:
        return _json_output(
            {"status": "invalid_request", "message": "Mutation action is unsupported."}
        )
    if not isinstance(project_id, str) or not project_id:
        return _json_output(
            {
                "status": "invalid_request",
                "message": "An explicit or selected project_id is required.",
            }
        )
    try:
        project_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return _json_output(
            {"status": "invalid_request", "message": "project_id must be a UUID."}
        )
    try:
        snapshot = await _read_snapshot(gns3, project_id)
    except Exception as exc:
        return _json_output(
            {
                "status": "read_failed",
                "dry_run": True,
                "message": "No drawing mutation was sent; project or drawing state could not be read completely.",
                "error_type": type(exc).__name__,
                "target": {"server": getattr(gns3, "base_url", None), "project_id": project_id},
            }
        )
    try:
        plan, blockers = _build_plan(gns3, snapshot, action, request)
        plan_sha256 = _fingerprint(
            {
                "operation": plan["operation"],
                "server": plan["server"],
                "project_id": plan["project_id"],
                "snapshot": plan["snapshot"],
                "request": plan["request"],
                "operations": plan["operations"],
            }
        )
    except Exception as exc:
        return _json_output(
            {
                "status": "invalid_request",
                "dry_run": True,
                "message": "No drawing mutation was sent; a complete plan could not be built.",
                "validation_error": "The drawing request is invalid or exceeds the supported limits.",
                "error_type": type(exc).__name__,
                "target": {"project_id": project_id},
            }
        )

    if blockers:
        return _preview(
            plan,
            plan_sha256,
            status="blocked",
            message="Resolve the blockers and request a new plan; no drawing was changed.",
            blockers=blockers,
        )
    if not confirm:
        return _preview(plan, plan_sha256)
    if not isinstance(expected_plan_sha256, str) or not re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ):
        return _preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Drawing changes require the exact fingerprint from the latest preview.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="The project, drawing inventory, SVG, or requested operation changed; no mutation was sent.",
        )

    loop = asyncio.get_running_loop()
    execution_deadline = loop.time() + _DRAWING_EXECUTION_TIMEOUT_SECONDS
    outcomes: list[dict[str, Any]] = []
    baseline = plan["snapshot"]
    operations = plan["operations"]
    for position, operation in enumerate(operations):
        index = position
        receipt = active_operation_receipt()
        if receipt is not None and receipt.scope == "drawing_mutation":
            receipt.begin_drawing_target(
                operation["action"],
                target_id=operation.get("drawing_id"),
                target_index=index if action == "batch" else None,
            )
        if loop.time() >= execution_deadline:
            outcomes.extend(
                _not_attempted(
                    operations,
                    position,
                    "The bounded drawing execution deadline expired before this operation was dispatched.",
                )
            )
            break
        try:
            before = await _read_snapshot(
                gns3,
                plan["project_id"],
                deadline=execution_deadline,
            )
        except Exception as exc:
            if loop.time() >= execution_deadline:
                outcomes.extend(
                    _not_attempted(
                        operations,
                        position,
                        "The bounded drawing execution deadline expired before this operation was dispatched.",
                    )
                )
                break
            outcomes.append(
                {"index": index, "action": operation["action"], "status": "unknown_before_attempt",
                 "reason": f"Fresh state could not be read ({type(exc).__name__}); request was not sent."}
            )
            outcomes.extend(_not_attempted(operations, position + 1, "A preceding operation could not be safely checked."))
            break
        if not hmac.compare_digest(_snapshot_fingerprint(before), _snapshot_fingerprint(baseline)):
            outcomes.append(
                {"index": index, "action": operation["action"], "status": "plan_changed_before_attempt",
                 "reason": "Project or drawing state changed after the preceding operation; request was not sent."}
            )
            outcomes.extend(_not_attempted(operations, position + 1, "The confirmed drawing snapshot changed."))
            break

        request_timeout = execution_deadline - loop.time()
        if request_timeout <= 0:
            outcomes.extend(
                _not_attempted(
                    operations,
                    position,
                    "The bounded drawing execution deadline expired before this operation was dispatched.",
                )
            )
            break
        request_timeout = min(_DRAWING_REQUEST_TIMEOUT_SECONDS, request_timeout)
        response: Any = None
        api_error_type: str | None = None
        try:
            if operation["action"] == "create":
                response = await gns3.create_drawing(
                    plan["project_id"],
                    operation["payload"],
                    timeout=request_timeout,
                    max_response_bytes=_DRAWING_MUTATION_RESPONSE_MAX_BYTES,
                )
            elif operation["action"] == "update":
                payload = {key: value for key, value in operation["payload"].items() if key != "svg_sha256"}
                response = await gns3.update_drawing(
                    plan["project_id"],
                    operation["drawing_id"],
                    payload,
                    timeout=request_timeout,
                    max_response_bytes=_DRAWING_MUTATION_RESPONSE_MAX_BYTES,
                )
            else:
                await gns3.delete_drawing(
                    plan["project_id"],
                    operation["drawing_id"],
                    timeout=request_timeout,
                )
            if _api_error(response):
                api_error_type = "ApiErrorResponse"
        except Exception as exc:
            api_error_type = type(exc).__name__

        if receipt is not None and receipt.scope == "drawing_mutation":
            response_id = response.get("drawing_id") if isinstance(response, dict) else None
            receipt.set_drawing_target_id(response_id or operation.get("drawing_id"))
            receipt.set_phase("readback")
        try:
            after = await _read_snapshot(gns3, plan["project_id"])
        except Exception as exc:
            outcomes.append(
                {
                    "index": index,
                    "action": operation["action"],
                    "status": "uncertain",
                    "drawing_id": operation.get("drawing_id"),
                    "api_error_type": api_error_type,
                    "reason": f"Post-mutation state could not be read ({type(exc).__name__}); inspect before retrying.",
                }
            )
            outcomes.extend(_not_attempted(operations, position + 1, "A preceding operation has an uncertain outcome."))
            break

        verified, observed_id, detail = _verify_delta(before, after, operation, response)
        if api_error_type:
            unchanged = hmac.compare_digest(_snapshot_fingerprint(before), _snapshot_fingerprint(after))
            if receipt is not None and receipt.scope == "drawing_mutation":
                receipt.set_drawing_target_id(observed_id or operation.get("drawing_id"))
                receipt.mark_readback(True if verified else False if unchanged else None)
                receipt.finish("partial" if verified else "uncertain")
            outcomes.append(
                {
                    "index": index,
                    "action": operation["action"],
                    "status": "effect_observed_after_api_error" if verified else "failed_no_change" if unchanged else "uncertain",
                    "drawing_id": observed_id or operation.get("drawing_id"),
                    "api_error_type": api_error_type,
                    "verification": detail,
                    "reason": "The API call reported an error; do not retry blindly.",
                }
            )
            outcomes.extend(_not_attempted(operations, position + 1, "A preceding API call failed or could not be attributed safely."))
            break
        if not verified:
            if receipt is not None and receipt.scope == "drawing_mutation":
                receipt.set_drawing_target_id(observed_id or operation.get("drawing_id"))
                receipt.mark_readback(None)
                receipt.finish("uncertain")
            outcomes.append(
                {"index": index, "action": operation["action"], "status": "uncertain",
                 "drawing_id": observed_id or operation.get("drawing_id"), "verification": detail}
            )
            outcomes.extend(_not_attempted(operations, position + 1, "A preceding operation could not be verified."))
            break
        outcomes.append(
            {"index": index, "action": operation["action"], "status": "completed",
             "drawing_id": observed_id, "verification": detail}
        )
        if receipt is not None and receipt.scope == "drawing_mutation":
            receipt.set_drawing_target_id(observed_id)
            receipt.mark_readback(True)
            receipt.finish("completed")
        baseline = after

    complete = len(outcomes) == len(operations) and all(item["status"] == "completed" for item in outcomes)
    return _json_output(
        {
            "status": "success" if complete else "partial_or_uncertain",
            "dry_run": False,
            "target": {
                "server": plan["server"],
                "project_id": plan["project_id"],
                "project_name": plan["snapshot"]["project"]["name"],
            },
            "plan_sha256": plan_sha256,
            "outcomes": outcomes,
            "completed_count": sum(item["status"] == "completed" for item in outcomes),
            "not_attempted_count": sum(item["status"] == "not_attempted" for item in outcomes),
            "warnings": [
                "Drawing create/update/delete endpoints do not accept a conditional fingerprint; concurrent writers can race after the final read.",
                "Batch operations are sequential and non-transactional; no rollback or blind retry is attempted.",
            ],
        }
    )
