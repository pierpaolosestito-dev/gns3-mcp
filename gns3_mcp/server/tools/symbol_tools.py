"""Bounded, read-only inventory of controller symbols."""

from __future__ import annotations

import asyncio
import json
import math
import re
import struct
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING, Any

from models import SymbolInfo

if TYPE_CHECKING:
    from interfaces import IGns3Client

_MAX_SYMBOL_INVENTORY_BYTES = 2 * 1024 * 1024
_MAX_SYMBOL_RECORDS = 5_000
_MAX_SYMBOL_OUTPUT_BYTES = 2 * 1024 * 1024
_MAX_SYMBOL_RAW_BYTES = 8 * 1024 * 1024
_MAX_SYMBOL_DIMENSION = 1_000_000
_SYMBOL_INVENTORY_DEADLINE_SECONDS = 45.0
_SVG_DIMENSION = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)(px|pt|pc|mm|cm|in|%)?$")
_SVG_UNITS = {"pt": 1.25, "pc": 15.0, "mm": 3.543307, "cm": 35.43307, "in": 90.0, "px": 1.0}


async def _read_symbol_inventory(gns3: "IGns3Client") -> list[SymbolInfo]:
    raw_symbols: Any = await gns3.get_symbols(max_response_bytes=_MAX_SYMBOL_INVENTORY_BYTES)
    if not isinstance(raw_symbols, list):
        raise ValueError("GNS3 symbol inventory must be a JSON array")
    if len(raw_symbols) > _MAX_SYMBOL_RECORDS:
        raise ValueError("GNS3 symbol inventory exceeds the supported record limit")
    symbols = [SymbolInfo.model_validate(item) for item in raw_symbols]
    symbol_ids = [symbol.symbol_id for symbol in symbols]
    if len(symbol_ids) != len(set(symbol_ids)):
        raise ValueError("GNS3 returned duplicate symbol identifiers")
    return symbols


def _safe_symbol(symbol_id: Any) -> str:
    if (
        not isinstance(symbol_id, str)
        or not symbol_id
        or len(symbol_id) > 2048
        or any(ord(char) < 32 or ord(char) == 127 for char in symbol_id)
    ):
        raise ValueError("symbol_id must be a bounded identifier from symbol_inventory")
    return symbol_id


def _dimension_pair(width: float, height: float) -> tuple[int, int]:
    if (
        not math.isfinite(width)
        or not math.isfinite(height)
        or width <= 0
        or height <= 0
        or width > _MAX_SYMBOL_DIMENSION
        or height > _MAX_SYMBOL_DIMENSION
    ):
        raise ValueError("Symbol dimensions are invalid or exceed the supported range")
    rounded = (round(width), round(height))
    if rounded[0] < 1 or rounded[1] < 1:
        raise ValueError("Symbol dimensions are smaller than one pixel")
    return rounded


def _svg_dimension(value: str, viewbox_extent: float | None) -> float:
    match = _SVG_DIMENSION.fullmatch(value.strip())
    if match is None:
        raise ValueError("SVG dimension uses an unsupported value or unit")
    magnitude = float(match.group(1))
    unit = match.group(2)
    if unit == "%":
        if viewbox_extent is None:
            raise ValueError("Percentage SVG dimensions require a valid viewBox")
        magnitude = viewbox_extent * magnitude / 100.0
    elif unit:
        magnitude *= _SVG_UNITS[unit]
    return magnitude


def _svg_dimensions(raw: bytes) -> tuple[int, int, str]:
    try:
        xml_text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("SVG symbol must use UTF-8 encoding") from exc
    upper_xml = xml_text.upper()
    if "<!DOCTYPE" in upper_xml or "<!ENTITY" in upper_xml:
        raise ValueError("SVG document type and entity declarations are not supported")
    root = ET.fromstring(xml_text)
    if root.tag.rsplit("}", 1)[-1] != "svg":
        raise ValueError("Symbol XML root is not SVG")

    viewbox_width = viewbox_height = None
    viewbox = root.attrib.get("viewBox")
    if viewbox is not None:
        parts = re.split(r"[\s,]+", viewbox.strip())
        if len(parts) != 4:
            raise ValueError("SVG viewBox must contain four numeric values")
        viewbox_width, viewbox_height = float(parts[2]), float(parts[3])
        if (
            not math.isfinite(viewbox_width)
            or not math.isfinite(viewbox_height)
            or viewbox_width <= 0
            or viewbox_height <= 0
        ):
            raise ValueError("SVG viewBox dimensions are invalid")

    width_value = root.attrib.get("width", "100%")
    height_value = root.attrib.get("height", "100%")
    width = _svg_dimension(width_value, viewbox_width)
    height = _svg_dimension(height_value, viewbox_height)
    dimensions = _dimension_pair(width, height)
    return dimensions[0], dimensions[1], "svg"


def _symbol_dimensions(raw: bytes) -> tuple[int, int, str]:
    if len(raw) >= 24 and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        if raw[8:16] != b"\x00\x00\x00\rIHDR":
            raise ValueError("PNG symbol does not begin with an IHDR chunk")
        width, height = struct.unpack(">II", raw[16:24])
        dimensions = _dimension_pair(width, height)
        return dimensions[0], dimensions[1], "png"

    if len(raw) >= 10 and raw[:6] in {b"GIF87a", b"GIF89a"}:
        width, height = struct.unpack("<HH", raw[6:10])
        dimensions = _dimension_pair(width, height)
        return dimensions[0], dimensions[1], "gif"

    if len(raw) >= 2 and raw.startswith(b"\xff\xd8"):
        position = 2
        for _ in range(100_000):
            if position >= len(raw) or raw[position] != 0xFF:
                raise ValueError("JPEG symbol has an invalid marker sequence")
            while position < len(raw) and raw[position] == 0xFF:
                position += 1
            if position >= len(raw):
                break
            marker = raw[position]
            position += 1
            if marker in {0xD9, 0xDA}:
                break
            if marker == 0x01 or 0xD0 <= marker <= 0xD7:
                continue
            if position + 2 > len(raw):
                raise ValueError("JPEG symbol contains a truncated segment length")
            segment_length = struct.unpack(">H", raw[position : position + 2])[0]
            if segment_length < 2 or position + segment_length > len(raw):
                raise ValueError("JPEG symbol contains an invalid segment")
            if 0xC0 <= marker <= 0xCF and marker not in {0xC4, 0xC8, 0xCC}:
                if segment_length < 7:
                    raise ValueError("JPEG frame header is truncated")
                height, width = struct.unpack(">HH", raw[position + 3 : position + 7])
                dimensions = _dimension_pair(width, height)
                return dimensions[0], dimensions[1], "jpeg"
            position += segment_length
        raise ValueError("JPEG symbol has no supported frame header")

    if len(raw) >= 10 and (raw.startswith(b"<?xml") or raw.startswith(b"<svg")):
        return _svg_dimensions(raw)

    raise ValueError("Symbol format is not a supported GIF, PNG, JPEG, or SVG image")


async def _read_verified_symbol_raw(
    gns3: "IGns3Client", symbol_id: Any
) -> tuple[SymbolInfo, bytes]:
    """Read one exact inventory-listed symbol and recheck its listing afterward."""
    exact_symbol_id = _safe_symbol(symbol_id)
    before = await _read_symbol_inventory(gns3)
    before_match = next((item for item in before if item.symbol_id == exact_symbol_id), None)
    if before_match is None:
        raise ValueError("symbol_id is not present in the current controller inventory")

    raw = await gns3.get_symbol_raw(exact_symbol_id, max_bytes=_MAX_SYMBOL_RAW_BYTES)
    after = await _read_symbol_inventory(gns3)
    after_match = next((item for item in after if item.symbol_id == exact_symbol_id), None)
    if after_match is None or after_match != before_match:
        raise ValueError("symbol inventory changed while reading the symbol")
    return before_match, raw


async def symbol_inventory_impl(
    gns3: "IGns3Client",
    *,
    include_builtin: bool = True,
    include_custom: bool = True,
) -> str:
    """Return bounded symbol metadata without exposing controller file paths or bytes."""
    if type(include_builtin) is not bool or type(include_custom) is not bool:
        raise ValueError("include_builtin and include_custom must be booleans")

    async def read_inventory() -> str:
        symbols = await _read_symbol_inventory(gns3)
        filtered = [
            symbol
            for symbol in symbols
            if (symbol.builtin and include_builtin) or (not symbol.builtin and include_custom)
        ]
        filtered.sort(
            key=lambda symbol: (
                symbol.theme.casefold(),
                symbol.filename.casefold(),
                symbol.symbol_id,
            )
        )
        result = {
            "status": "ok",
            "scope": "controller_symbol_inventory",
            "pagination": "not_supported_by_gns3_api",
            "complete": True,
            "server_symbol_count": len(symbols),
            "returned_count": len(filtered),
            "filters": {
                "include_builtin": include_builtin,
                "include_custom": include_custom,
            },
            "symbols": [symbol.model_dump(mode="json") for symbol in filtered],
            "limitations": [
                "GNS3 returns the full symbol list in one unpaginated response.",
                "Inventory metadata does not prove that a symbol can be rendered by every client.",
            ],
        }
        output = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        if len(output.encode("utf-8")) > _MAX_SYMBOL_OUTPUT_BYTES:
            raise ValueError("GNS3 symbol inventory exceeds the supported output limit")
        return output

    try:
        return await asyncio.wait_for(
            read_inventory(), timeout=_SYMBOL_INVENTORY_DEADLINE_SECONDS
        )
    except Exception as exc:
        return json.dumps(
            {
                "status": "error",
                "error_type": type(exc).__name__,
                "message": "The bounded GNS3 symbol inventory could not be read or validated.",
                "complete": False,
                "next_action": (
                    "Check Symbol.Audit permission and the controller symbol inventory size; "
                    "the tool does not return partial inventories."
                ),
            },
            ensure_ascii=False,
        )


async def symbol_dimensions_impl(gns3: "IGns3Client", symbol_id: str) -> str:
    """Compute dimensions locally from one exact inventory-verified bounded symbol."""
    try:
        exact_symbol_id = _safe_symbol(symbol_id)
        before_match, raw = await asyncio.wait_for(
            _read_verified_symbol_raw(gns3, exact_symbol_id), timeout=120.0
        )
        width, height, filetype = _symbol_dimensions(raw)
        result = {
            "status": "ok",
            "symbol_id": exact_symbol_id,
            "filename": before_match.filename,
            "theme": before_match.theme,
            "builtin": before_match.builtin,
            "width": width,
            "height": height,
            "filetype": filetype,
            "source": "bounded_raw_file_parsed_locally",
            "path_returned": False,
            "bytes_returned": False,
            "consistency": "inventory_matches_before_and_after; raw file may still change between reads",
        }
        output = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        if len(output.encode("utf-8")) > _MAX_SYMBOL_OUTPUT_BYTES:
            raise ValueError("Symbol dimensions result exceeds the output limit")
        return output
    except Exception as exc:
        return json.dumps(
            {
                "status": "error",
                "error_type": type(exc).__name__,
                "message": "The exact symbol could not be read and parsed within the configured limits.",
                "complete": False,
                "next_action": (
                    "Use symbol_inventory to copy an exact symbol_id. The tool supports bounded "
                    "GIF, PNG, JPEG, and UTF-8 SVG files only."
                ),
            },
            ensure_ascii=False,
        )
