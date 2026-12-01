"""
Widget Manager for Traffic Graph Widgets (v0.5.0)

Manages lifecycle of traffic monitoring widgets embedded in GNS3 topology.
Widgets display real-time traffic statistics as mini bar charts via GNS3 Drawing API.

Features:
- Bridge discovery: Maps GNS3 link IDs to ubridge TCP hypervisor bridges
- Traffic monitoring: Queries ubridge via TCP for IN/OUT packet/byte counters
- SVG generation: Creates mini bar charts with RX/TX rates
- State persistence: Saves widget state to JSON file
- Graceful lifecycle: Preserves managed drawings and state on shutdown

v0.4.1: Fixed bridge discovery to use ubridge TCP hypervisor instead of Linux bridges.
GNS3 uses ubridge for networking, not Linux bridges. Each node has its own ubridge
instance running on a unique TCP port. Bridge names follow pattern:
- QEMU-<node_id>-<adapter_number> for QEMU nodes
- <node_id>-<adapter_number> for NAT/cloud nodes

v0.4.2: Widget visualization enhancements:
- inverse flag: Swap TX/RX direction to show traffic from second node's perspective
- chart_type: Support for "bar" (default) and "timeseries" charts
- Direction arrow: Visual indicator showing traffic flow direction
- History buffer: Circular buffer (30 data points) for time-series charts
- Time-series SVG: Area chart with TX above line (blue), RX below (green)

v0.4.3: Widget update support & improved visibility:
- update_widget(): Modify inverse, chart_type, position without recreation
- Arrows now larger (15x12px) and bright orange (#ff8800) for visibility
- Arrow has stroke outline for better contrast

v0.5.0: Dynamic icon sizes for accurate topology rendering:
- Node centers calculated based on icon type (PNG=78px, SVG=58px)
- Widget midpoints use icon-aware center calculation
- Frontend receives icon_size per node for correct link positioning
"""

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import re
import stat
import tempfile
import uuid
from functools import wraps
from datetime import datetime
from typing import Any

import httpx

from .controller_config import ControllerSettings
from .models import (
    BridgeInfo,
    TopologyInfo,
    TrafficDelta,
    TrafficStats,
    WidgetInfo,
    WidgetPublicInfo,
)

logger = logging.getLogger(__name__)

# Constants
WIDGET_WIDTH = 100
WIDGET_HEIGHT = 60
UPDATE_INTERVAL = 15  # seconds
STATE_FILE = "/var/lib/gns3-ssh-proxy/widgets.json"
MAX_WIDGET_PROJECTS = 64
MAX_WIDGET_STATE_BYTES = 4 * 1024 * 1024
UBRIDGE_DISCOVERY_CACHE_TTL = 60  # seconds - how often to refresh ubridge port discovery


class WidgetAuthorizationError(ValueError):
    """Raised when a widget request falls outside the configured project scope."""


class WidgetOperationError(RuntimeError):
    """Raised for fixed, non-sensitive widget operation conflicts/outcomes."""


def _serialize_widget_mutations(method):
    """Serialize API writes with recovery and the periodic updater."""
    @wraps(method)
    async def wrapped(self, *args, **kwargs):
        async with self._mutation_lock:
            return await method(self, *args, **kwargs)

    return wrapped


def _canonical_uuid(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a canonical UUID")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise ValueError(f"{field_name} must be a canonical UUID") from None
    normalized = str(parsed)
    if value.lower() != normalized:
        raise ValueError(f"{field_name} must be a canonical UUID")
    return normalized


def _load_allowed_project_ids() -> frozenset[str]:
    raw = os.getenv("WIDGET_ALLOWED_PROJECT_IDS", "")
    if not raw.strip():
        raise RuntimeError("WIDGET_ALLOWED_PROJECT_IDS is required when widgets are enabled")
    values = [item.strip() for item in raw.split(",")]
    if not values or len(values) > MAX_WIDGET_PROJECTS or any(not item for item in values):
        raise RuntimeError("WIDGET_ALLOWED_PROJECT_IDS must contain 1-64 project UUIDs")
    try:
        canonical = [_canonical_uuid(item, "project_id") for item in values]
    except ValueError:
        raise RuntimeError("WIDGET_ALLOWED_PROJECT_IDS contains an invalid project UUID") from None
    if len(set(canonical)) != len(canonical):
        raise RuntimeError("WIDGET_ALLOWED_PROJECT_IDS contains duplicate project UUIDs")
    return frozenset(canonical)


def _load_ownership_key() -> bytes:
    value = os.getenv("WIDGET_OWNERSHIP_KEY", "")
    encoded = value.encode("utf-8")
    if len(encoded) < 32 or b"\n" in encoded or b"\r" in encoded:
        raise RuntimeError(
            "WIDGET_OWNERSHIP_KEY must be a stable secret of at least 32 UTF-8 bytes"
        )
    return encoded


def _get_icon_size(symbol: str | None) -> int:
    """Determine icon size based on symbol type.

    GNS3 uses different icon sizes:
    - PNG symbols (custom icons): 78×78 pixels
    - SVG symbols (builtin icons): 58×58 pixels
    """
    if symbol and symbol.lower().endswith(".png"):
        return 78
    return 58


class WidgetManager:
    """Manages traffic graph widgets for GNS3 topology"""

    def __init__(
        self,
        controller: ControllerSettings,
        proxy_id: str = "main",
    ):
        self.controller = controller
        if not isinstance(proxy_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", proxy_id):
            raise RuntimeError("PROXY_ID must contain 1-64 ASCII letters, digits, '.', '_' or '-' ")
        self.proxy_id = proxy_id
        self.allowed_project_ids = _load_allowed_project_ids()
        self._ownership_key = _load_ownership_key()

        # State
        self.widgets: dict[str, WidgetInfo] = {}
        self.pending_creates: dict[str, WidgetInfo] = {}
        self._state_persistence_ok = True
        self.bearer_token: str | None = None
        self._update_task: asyncio.Task | None = None
        self._running = False
        self._http_client: httpx.AsyncClient | None = None
        self._mutation_lock = asyncio.Lock()

        # ubridge discovery cache
        self._ubridge_cache: dict[int, list[str]] = {}  # port -> list of bridge names
        self._ubridge_cache_time: datetime | None = None

    # =========================================================================
    # Lifecycle Management
    # =========================================================================

    async def initialize(self) -> None:
        """Initialize widget manager: load state, recover orphans, start update loop"""
        logger.info("Initializing widget manager...")

        # Create HTTP client
        self._http_client = httpx.AsyncClient(
            timeout=30.0,
            verify=self.controller.verify_tls,
            trust_env=False,
            follow_redirects=False,
        )

        try:
            # Authenticate with GNS3
            await self._authenticate()

            # Load saved state; corrupt/unreadable state fails startup closed.
            self._load_state()

            # Reconcile only records whose project scope is explicitly authorized.
            await self._verify_widgets()
        except BaseException:
            self._running = False
            if self._http_client is not None:
                await self._http_client.aclose()
                self._http_client = None
            raise

        # Start update loop
        self._running = True
        self._update_task = asyncio.create_task(self._update_loop())
        logger.info(f"Widget manager initialized with {len(self.widgets)} widgets")

    async def shutdown(self) -> None:
        """Stop background updates and preserve managed drawings/state."""
        logger.info("Shutting down widget manager...")
        self._running = False

        # Cancel update task
        if self._update_task:
            self._update_task.cancel()
            try:
                await self._update_task
            except asyncio.CancelledError:
                pass

        # Drawings are persistent project data. Process shutdown is not consent
        # to remove them; only an explicit, verified delete may do so.
        try:
            async with self._mutation_lock:
                if not self._save_state():
                    logger.warning("Failed to persist widget state during shutdown")
        except Exception:
            logger.warning("Failed to persist widget state during shutdown")

        # Close HTTP client
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None

        logger.info("Widget manager shutdown complete")

    def _require_allowed_project(self, project_id: str) -> str:
        canonical = _canonical_uuid(project_id, "project_id")
        if canonical not in self.allowed_project_ids:
            raise WidgetAuthorizationError("Project is outside the configured widget scope")
        return canonical

    def _ownership_marker(self, widget_id: str, project_id: str, link_id: str) -> str:
        widget_id = _canonical_uuid(widget_id, "widget_id")
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        payload = "\0".join(("gns3-traffic-widget-v2", self.proxy_id, widget_id, project_id, link_id))
        signature = hmac.new(self._ownership_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"gns3-traffic-widget:v2:{self.proxy_id}:{widget_id}:{project_id}:{link_id}:{signature}"

    def _pending_create_key(self, project_id: str, link_id: str) -> str:
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        return f"{project_id}:{link_id}"

    def _mark_svg_owned(
        self, svg: str, widget_id: str, project_id: str, link_id: str
    ) -> str:
        marker = self._ownership_marker(widget_id, project_id, link_id)
        descriptions = (
            f"<desc>gns3-traffic-widget:proxy={self.proxy_id}:timeseries</desc>",
            f"<desc>gns3-traffic-widget:proxy={self.proxy_id}</desc>",
        )
        for description in descriptions:
            if description in svg:
                return svg.replace(description, f"<desc>{marker}</desc>", 1)
        raise RuntimeError("Generated widget SVG did not contain its ownership marker")

    def _drawing_is_owned(self, drawing: dict[str, Any], widget: WidgetInfo) -> bool:
        svg = drawing.get("svg")
        if not isinstance(svg, str):
            return False
        return self._verified_marker_ids(svg, widget.project_id, widget.link_id) == [
            widget.widget_id
        ]

    def _verified_marker_ids(
        self, svg: str, project_id: str, link_id: str
    ) -> list[str]:
        """Return widget IDs from valid ownership markers for this project/link."""
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        widget_ids: list[str] = []
        for description in re.findall(r"<desc>([^<]{1,512})</desc>", svg):
            fields = description.split(":")
            if len(fields) != 7 or fields[:2] != ["gns3-traffic-widget", "v2"]:
                continue
            _, _, marker_proxy, raw_widget_id, raw_project_id, raw_link_id, _ = fields
            if marker_proxy != self.proxy_id:
                continue
            try:
                widget_id = _canonical_uuid(raw_widget_id, "widget_id")
                marker_project_id = _canonical_uuid(raw_project_id, "project_id")
                marker_link_id = _canonical_uuid(raw_link_id, "link_id")
                expected = self._ownership_marker(
                    widget_id, marker_project_id, marker_link_id
                )
            except (ValueError, WidgetAuthorizationError):
                continue
            if marker_project_id != project_id or marker_link_id != link_id:
                continue
            if hmac.compare_digest(description, expected):
                widget_ids.append(widget_id)
        return widget_ids

    async def _get_owned_drawing(self, widget: WidgetInfo) -> dict[str, Any]:
        if widget.ownership_version != 2:
            raise WidgetAuthorizationError("Legacy widget state does not prove ownership")
        drawing = await self._get_drawing(widget.project_id, widget.drawing_id)
        if not self._drawing_is_owned(drawing, widget):
            raise WidgetAuthorizationError("Drawing ownership could not be verified")
        return drawing

    @staticmethod
    def _is_not_found(error: Exception) -> bool:
        return (
            isinstance(error, httpx.HTTPStatusError)
            and error.response.status_code == 404
        )

    @staticmethod
    def public_widget(widget: WidgetInfo) -> WidgetPublicInfo:
        return WidgetPublicInfo(
            widget_id=widget.widget_id,
            link_id=widget.link_id,
            project_id=widget.project_id,
            x=widget.x,
            y=widget.y,
            angle=widget.angle,
            inverse=widget.inverse,
            chart_type=widget.chart_type,
            created_at=widget.created_at,
            last_update=widget.last_update,
        )

    @property
    def persistence_warning(self) -> str | None:
        if self._state_persistence_ok:
            return None
        return (
            "The controller operation may have completed, but local widget state was not "
            "persisted. Inspect GNS3 before retrying or restarting the proxy."
        )

    # =========================================================================
    # Widget CRUD Operations
    # =========================================================================

    @_serialize_widget_mutations
    async def create_widget(
        self,
        link_id: str,
        project_id: str,
        x: int | None = None,
        y: int | None = None,
        inverse: bool = False,
        chart_type: str = "bar",
    ) -> WidgetInfo:
        """Create a traffic widget for a link"""
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        pending_key = self._pending_create_key(project_id, link_id)
        if chart_type not in ("bar", "timeseries"):
            raise ValueError("chart_type must be 'bar' or 'timeseries'")

        if pending_key in self.pending_creates:
            raise WidgetOperationError(
                "A prior widget create is unresolved for this link; inspect GNS3 before retrying."
            )

        # Check if widget already exists for this link
        for widget in self.widgets.values():
            if widget.project_id == project_id and widget.link_id == link_id:
                raise ValueError(f"Widget already exists for link {link_id}")

        # Detect signed drawings left by an uncertain create or failed state
        # write. Never silently duplicate or adopt a drawing without its record.
        existing_drawings = await self._list_drawings(project_id)
        if any(
            isinstance(drawing.get("svg"), str)
            and self._verified_marker_ids(drawing["svg"], project_id, link_id)
            for drawing in existing_drawings
        ):
            raise ValueError(
                "A signed widget drawing already exists for this link without a "
                "managed state record; inspect or remove it before creating another."
            )

        # Discover bridge for this link (async, queries ubridge)
        bridge_info = await self._discover_bridge(link_id, project_id)
        if not bridge_info:
            raise ValueError(f"Could not find bridge for link {link_id}")
        ubridge_port, bridge_name = bridge_info

        # Calculate position and angle (always need angle for arrow direction)
        link_pos = await self._get_link_midpoint(project_id, link_id)
        angle = link_pos.get("angle", 0.0)
        # Offset by half widget size to center it (GNS3 uses top-left corner)
        if x is None:
            x = link_pos.get("x", 0) - WIDGET_WIDTH // 2
        if y is None:
            y = link_pos.get("y", 0) - WIDGET_HEIGHT // 2

        # Read initial stats via ubridge TCP
        stats = await self._ubridge_get_stats(ubridge_port, bridge_name)

        # Apply inverse flag (swap TX/RX if requested)
        if inverse:
            stats = self._swap_stats(stats)

        widget_id = str(uuid.uuid4())

        widget = WidgetInfo(
            ownership_version=2,
            widget_id=widget_id,
            link_id=link_id,
            # Before the POST, widget_id is a private sentinel so the intent can
            # be persisted. It is replaced with the controller drawing ID below.
            drawing_id=widget_id,
            bridge_name=bridge_name,
            ubridge_port=ubridge_port,
            proxy_id=self.proxy_id,
            project_id=project_id,
            x=x,
            y=y,
            angle=angle,
            inverse=inverse,
            chart_type=chart_type,
            last_stats=stats,
        )

        # Generate initial SVG with an authenticated, stable ownership marker.
        svg = self._generate_svg(stats, None, inverse=inverse, chart_type=chart_type, angle=angle)
        svg = self._mark_svg_owned(svg, widget_id, project_id, link_id)

        # Create drawing in GNS3
        drawing_data = {
            "x": x,
            "y": y,
            "z": 100,  # Above links, below nodes
            "svg": svg,
            "rotation": 0,
            "locked": False,
        }

        # Persist enough signed identity/configuration to recover a successful
        # POST after timeout or process restart. No drawing write happens if the
        # local intent cannot be durably recorded.
        self.pending_creates[pending_key] = widget
        if not self._save_state():
            self.pending_creates.pop(pending_key, None)
            raise WidgetOperationError(
                "Widget create intent could not be persisted; no drawing was created."
            )

        try:
            drawing = await self._create_drawing(project_id, drawing_data)
            drawing_id = _canonical_uuid(drawing.get("drawing_id"), "drawing_id")
            if not self._drawing_is_owned(drawing, widget):
                raise ValueError("Controller response did not preserve ownership marker")
        except Exception as create_error:
            # A timed out or malformed response can follow a successful POST.
            # Reconcile its unique signed marker before permitting another create.
            try:
                matches = await self._find_widget_drawings(
                    project_id, link_id, widget_id
                )
            except Exception:
                raise WidgetOperationError(
                    "Widget creation could not be reconciled; inspect the project "
                    "before retrying."
                ) from None
            if len(matches) != 1:
                if len(matches) > 1:
                    raise WidgetOperationError(
                        "Widget creation is ambiguous: multiple signed drawings exist; "
                        "inspect the project before retrying."
                    ) from None
                if (
                    isinstance(create_error, httpx.HTTPStatusError)
                    and 400 <= create_error.response.status_code < 500
                    and create_error.response.status_code not in {408, 425, 429}
                ):
                    self.pending_creates.pop(pending_key, None)
                    if not self._save_state():
                        self.pending_creates[pending_key] = widget
                    raise WidgetOperationError(
                        "Controller rejected widget creation "
                        f"(HTTP {create_error.response.status_code}); no signed drawing was observed."
                    ) from None
                raise WidgetOperationError(
                    "Widget creation could not be verified; inspect the project "
                    "before retrying."
                ) from None
            drawing = matches[0]
            drawing_id = _canonical_uuid(drawing.get("drawing_id"), "drawing_id")

        widget.drawing_id = drawing_id

        # Replace the pending intent with the fully reconciled managed record.
        self.widgets[widget.widget_id] = widget
        self.pending_creates.pop(pending_key, None)
        self._save_state()

        logger.info(f"Created widget {widget.widget_id} for link {link_id} (bridge: {bridge_name}, port: {ubridge_port})")
        return widget

    @_serialize_widget_mutations
    async def delete_widget(self, widget_id: str) -> WidgetInfo:
        """Delete a traffic widget"""
        widget_id = _canonical_uuid(widget_id, "widget_id")
        if widget_id not in self.widgets:
            raise ValueError(f"Widget {widget_id} not found")

        widget = self.widgets[widget_id]
        await self._get_owned_drawing(widget)

        # Retire and persist local intent before DELETE. If persistence is
        # unavailable, do not perform a controller mutation that recovery could
        # later reverse by recreating from stale state.
        del self.widgets[widget_id]
        if not self._save_state():
            self.widgets[widget_id] = widget
            raise WidgetOperationError(
                "Widget state could not be persisted; drawing was not deleted."
            )

        try:
            await self._get_owned_drawing(widget)
        except Exception as ownership_error:
            if self._is_not_found(ownership_error):
                logger.info("Widget drawing was already absent during delete")
                return widget
            if not isinstance(ownership_error, WidgetAuthorizationError):
                # DELETE has not been sent, so an unknown ownership read must
                # not retire a still-managed record from the state file.
                self.widgets[widget_id] = widget
                if not self._save_state():
                    raise WidgetOperationError(
                        "Widget ownership could not be reverified; drawing was left untouched "
                        "and local state could not be restored."
                    ) from None
                raise WidgetOperationError(
                    "Widget ownership could not be reverified; drawing was left untouched."
                ) from None
            raise WidgetOperationError(
                "Widget drawing ownership changed; drawing was left untouched."
            ) from None

        try:
            await self._delete_drawing(widget.project_id, widget.drawing_id)
        except Exception:
            # Resolve timeout/HTTP errors without retrying the destructive call.
            try:
                drawing = await self._get_drawing(widget.project_id, widget.drawing_id)
            except Exception as read_error:
                if not self._is_not_found(read_error):
                    raise WidgetOperationError(
                        "Widget deletion outcome is uncertain; inspect GNS3 before retrying."
                    ) from None
                # A 404 confirms the delete (or an already absent drawing).
            else:
                if not self._drawing_is_owned(drawing, widget):
                    raise WidgetOperationError(
                        "Widget drawing changed ownership during deletion; it was left untouched."
                    ) from None
                self.widgets[widget_id] = widget
                if not self._save_state():
                    raise WidgetOperationError(
                        "Widget drawing remains, but local state could not be restored; "
                        "inspect GNS3 before retrying."
                    ) from None
                raise WidgetOperationError(
                    "Widget deletion failed; the owned drawing remains."
                ) from None

        logger.info(f"Deleted widget {widget_id}")
        return widget

    def list_widgets(self) -> list[WidgetInfo]:
        """List all widgets"""
        return list(self.widgets.values())

    def get_widget(self, widget_id: str) -> WidgetInfo | None:
        """Get a widget by canonical UUID, rejecting malformed identifiers."""
        widget_id = _canonical_uuid(widget_id, "widget_id")
        return self.widgets.get(widget_id)

    @_serialize_widget_mutations
    async def update_widget(
        self,
        widget_id: str,
        inverse: bool | None = None,
        chart_type: str | None = None,
        x: int | None = None,
        y: int | None = None,
    ) -> WidgetInfo:
        """Update widget parameters (inverse, chart_type, position)

        Changes take effect on next update cycle (15 seconds).
        Position changes are applied immediately.
        """
        widget_id = _canonical_uuid(widget_id, "widget_id")
        if widget_id not in self.widgets:
            raise ValueError(f"Widget {widget_id} not found")

        widget = self.widgets[widget_id]
        self._require_allowed_project(widget.project_id)
        await self._get_owned_drawing(widget)
        updated = widget.model_copy(deep=True)
        changed = False

        # Update parameters if provided
        if inverse is not None and inverse != updated.inverse:
            updated.inverse = inverse
            # Clear history when changing direction (data would be confusing)
            updated.history = []
            changed = True

        if chart_type is not None and chart_type != updated.chart_type:
            if chart_type not in ("bar", "timeseries"):
                raise ValueError("chart_type must be 'bar' or 'timeseries'")
            updated.chart_type = chart_type
            changed = True

        # Update position if provided
        position_changed = False
        if x is not None and x != updated.x:
            updated.x = x
            position_changed = True
        if y is not None and y != updated.y:
            updated.y = y
            position_changed = True

        drawing_data: dict[str, Any] = {}
        if position_changed:
            drawing_data.update({"x": updated.x, "y": updated.y})
            changed = True

        if updated.inverse != widget.inverse or updated.chart_type != widget.chart_type:
            svg = self._generate_svg(
                updated.last_stats,
                updated.last_delta,
                inverse=updated.inverse,
                chart_type=updated.chart_type,
                history=updated.history,
                angle=updated.angle,
            )
            drawing_data["svg"] = self._mark_svg_owned(
                svg, updated.widget_id, updated.project_id, updated.link_id
            )

        if changed:
            await self._update_drawing(widget.project_id, widget.drawing_id, drawing_data)
            self.widgets[widget_id] = updated
            self._save_state()
            logger.info(f"Updated widget {widget_id}")

        return updated

    async def refresh_widgets(self) -> int:
        """Force immediate refresh of all widgets"""
        count = await self._update_all_widgets()
        return count

    # =========================================================================
    # ubridge Discovery and TCP Client
    # =========================================================================

    async def _discover_ubridge_ports(self) -> list[int]:
        """Discover ubridge TCP ports by scanning /proc on GNS3 host.

        Container runs with pid: host, so we can see host processes via /proc.
        This is more reliable than 'ps aux' which doesn't work well in slim containers.
        """
        ports = []
        proc_path = "/proc"
        try:
            for entry in os.listdir(proc_path):
                if not entry.isdigit():
                    continue
                cmdline_path = os.path.join(proc_path, entry, "cmdline")
                try:
                    with open(cmdline_path, "r") as f:
                        cmdline = f.read()
                    if "ubridge" in cmdline and "-H" in cmdline:
                        # cmdline uses null separators, convert to space
                        cmdline = cmdline.replace("\x00", " ")
                        # Extract port from "-H 0.0.0.0:PORT" or "-H :PORT"
                        match = re.search(r"-H\s+[\d.]*:?(\d+)", cmdline)
                        if match:
                            ports.append(int(match.group(1)))
                except (OSError, IOError):
                    # Process may have exited or we don't have permission
                    continue
            logger.debug(f"Discovered ubridge ports: {ports}")
            return ports
        except Exception as e:
            logger.warning(f"Error discovering ubridge ports: {e}")
            return []

    async def _ubridge_list_bridges(self, port: int) -> list[str]:
        """Get bridge list from ubridge via TCP."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port),
                timeout=5.0
            )
            try:
                writer.write(b"bridge list\n")
                await writer.drain()
                response = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                bridges = []
                for line in response.decode().split("\n"):
                    # Parse: "101 QEMU-xxx-0 (NIOs = 2)"
                    match = re.match(r"101\s+(\S+)", line)
                    if match:
                        bridges.append(match.group(1))
                return bridges
            finally:
                writer.close()
                await writer.wait_closed()
        except asyncio.TimeoutError:
            logger.debug(f"Timeout connecting to ubridge port {port}")
            return []
        except ConnectionRefusedError:
            logger.debug(f"Connection refused to ubridge port {port}")
            return []
        except Exception as e:
            logger.debug(f"Error querying ubridge port {port}: {e}")
            return []

    async def _ubridge_get_stats(self, port: int, bridge_name: str) -> TrafficStats:
        """Get traffic stats from ubridge via TCP."""
        stats = TrafficStats(timestamp=datetime.utcnow())
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port),
                timeout=5.0
            )
            try:
                writer.write(f"bridge get_stats {bridge_name}\n".encode())
                await writer.drain()
                response = await asyncio.wait_for(reader.read(4096), timeout=5.0)

                for line in response.decode().split("\n"):
                    # Parse: "101 Source NIO: IN: 272 packets (41927 bytes) OUT: 2704 packets (235833 bytes)"
                    match = re.match(
                        r"101\s+(Source|Destination) NIO:\s+"
                        r"IN:\s+(\d+) packets \((\d+) bytes\)\s+"
                        r"OUT:\s+(\d+) packets \((\d+) bytes\)",
                        line
                    )
                    if match:
                        nio_type = match.group(1)
                        in_pkts = int(match.group(2))
                        in_bytes = int(match.group(3))
                        out_pkts = int(match.group(4))
                        out_bytes = int(match.group(5))

                        if nio_type == "Source":
                            # Source NIO represents the node's perspective:
                            # - IN = traffic received by this node
                            # - OUT = traffic sent by this node
                            stats.rx_packets = in_pkts
                            stats.rx_bytes = in_bytes
                            stats.tx_packets = out_pkts
                            stats.tx_bytes = out_bytes
                        # Ignore Destination NIO - it's the same traffic from other end

                return stats
            finally:
                writer.close()
                await writer.wait_closed()
        except Exception as e:
            logger.warning(f"Error getting stats from ubridge port {port}: {e}")
            return stats

    async def _refresh_ubridge_cache(self) -> None:
        """Refresh the ubridge port -> bridges cache."""
        now = datetime.utcnow()
        if (
            self._ubridge_cache_time is not None
            and (now - self._ubridge_cache_time).total_seconds() < UBRIDGE_DISCOVERY_CACHE_TTL
        ):
            return  # Cache is still valid

        logger.debug("Refreshing ubridge cache...")
        self._ubridge_cache = {}
        ports = await self._discover_ubridge_ports()
        for port in ports:
            bridges = await self._ubridge_list_bridges(port)
            if bridges:
                self._ubridge_cache[port] = bridges
        self._ubridge_cache_time = now
        logger.debug(f"ubridge cache refreshed: {len(self._ubridge_cache)} ports")

    async def _discover_bridge(
        self, link_id: str, project_id: str
    ) -> tuple[int, str] | None:
        """
        Discover ubridge port and bridge name for a GNS3 link.

        Returns (ubridge_port, bridge_name) or None if not found.

        GNS3 bridge naming:
        - QEMU-<node_id>-<adapter_number> for QEMU nodes
        - <node_id>-<adapter_number> for NAT/cloud nodes
        """
        # 1. Get link info from GNS3 API
        try:
            link = await self._get_link(project_id, link_id)
        except Exception as e:
            logger.warning(f"Failed to get link {link_id}: {e}")
            return None

        nodes = link.get("nodes", [])
        if len(nodes) < 2:
            logger.warning(f"Link {link_id} has fewer than 2 nodes")
            return None

        # 2. Construct expected bridge names for both endpoints
        # We try node_a first, then node_b if needed
        bridge_candidates = []
        for node_ref in nodes[:2]:
            node_id = node_ref.get("node_id")
            try:
                node_id = _canonical_uuid(node_id, "node_id")
            except ValueError:
                continue
            adapter = node_ref.get("adapter_number", 0)
            if not isinstance(adapter, int) or isinstance(adapter, bool) or not 0 <= adapter <= 65535:
                continue
            bridge_candidates.extend([
                f"QEMU-{node_id}-{adapter}",
                f"{node_id}-{adapter}",
            ])

        # 3. Refresh ubridge cache if needed
        await self._refresh_ubridge_cache()

        # 4. Search for matching bridge - iterate candidates first to respect
        # link node ordering (first node in link is preferred)
        for candidate in bridge_candidates:
            for port, bridges in self._ubridge_cache.items():
                for bridge_name in bridges:
                    if bridge_name == candidate:
                        logger.debug(
                            f"Found bridge {bridge_name} on port {port} for link {link_id}"
                        )
                        return (port, bridge_name)

        logger.warning(f"Could not find bridge for link {link_id}")
        return None

    async def list_bridges(self) -> list[BridgeInfo]:
        """List bridges only when their node belongs to an allowed project."""
        bridges = []
        allowed_node_ids: set[str] = set()
        for project_id in sorted(self.allowed_project_ids):
            try:
                for node in await self._get_project_nodes(project_id):
                    try:
                        node_id = _canonical_uuid(node.get("node_id"), "node_id")
                    except ValueError:
                        continue
                    allowed_node_ids.add(node_id)
            except Exception:
                # Incomplete authorization evidence must not broaden results.
                continue

        # Refresh cache
        await self._refresh_ubridge_cache()

        for port, bridge_names in self._ubridge_cache.items():
            for bridge_name in bridge_names:
                # Try to extract node_id and adapter from bridge name
                match = re.fullmatch(
                    r"(?:QEMU-)?([0-9a-fA-F-]{36})-(\d{1,5})", bridge_name
                )
                if not match:
                    continue
                try:
                    node_id = _canonical_uuid(match.group(1), "node_id")
                except ValueError:
                    continue
                if node_id not in allowed_node_ids:
                    continue
                adapter = int(match.group(2))

                # Do not query or return counters for bridges outside project scope.
                stats = await self._ubridge_get_stats(port, bridge_name)

                # Check if widget exists for this bridge
                has_widget = any(
                    w.bridge_name == bridge_name for w in self.widgets.values()
                )

                bridges.append(BridgeInfo(
                    name=bridge_name,
                    node_id=node_id,
                    adapter=adapter,
                    stats=stats,
                    has_widget=has_widget,
                ))

        return bridges

    async def _get_link(
        self,
        project_id: str,
        link_id: str,
    ) -> dict[str, Any]:
        """Get link details from GNS3 API."""
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        url = f"{self.controller.base_url}/v3/projects/{project_id}/links/{link_id}"
        assert self._http_client is not None
        response = await self._http_client.get(
            url,
            headers=self._get_headers(),
        )
        response.raise_for_status()
        link = response.json()
        if not isinstance(link, dict):
            raise ValueError("Controller returned an invalid link record")
        returned_id = link.get("link_id")
        if returned_id is not None and _canonical_uuid(returned_id, "link_id") != link_id:
            raise ValueError("Controller returned a different link identifier")
        return link

    # =========================================================================
    # Traffic Statistics
    # =========================================================================

    def _swap_stats(self, stats: TrafficStats) -> TrafficStats:
        """Swap TX/RX values for inverse mode (second node's perspective)"""
        return TrafficStats(
            rx_bytes=stats.tx_bytes,
            tx_bytes=stats.rx_bytes,
            rx_packets=stats.tx_packets,
            tx_packets=stats.rx_packets,
            rx_errors=stats.tx_errors,
            tx_errors=stats.rx_errors,
            timestamp=stats.timestamp,
        )

    def _swap_delta(self, delta: TrafficDelta) -> TrafficDelta:
        """Swap TX/RX values in delta for inverse mode"""
        return TrafficDelta(
            rx_bps=delta.tx_bps,
            tx_bps=delta.rx_bps,
            rx_pps=delta.tx_pps,
            tx_pps=delta.rx_pps,
            interval_seconds=delta.interval_seconds,
        )

    def _calculate_delta(
        self,
        current: TrafficStats,
        previous: TrafficStats | None,
    ) -> TrafficDelta:
        """Calculate traffic rate from two measurements"""
        if previous is None:
            return TrafficDelta()

        interval = (current.timestamp - previous.timestamp).total_seconds()
        if interval <= 0:
            return TrafficDelta()

        return TrafficDelta(
            rx_bps=(current.rx_bytes - previous.rx_bytes) / interval,
            tx_bps=(current.tx_bytes - previous.tx_bytes) / interval,
            rx_pps=(current.rx_packets - previous.rx_packets) / interval,
            tx_pps=(current.tx_packets - previous.tx_packets) / interval,
            interval_seconds=interval,
        )

    # =========================================================================
    # SVG Generation
    # =========================================================================

    def _format_rate(self, bps: float) -> str:
        """Format bytes/sec as human readable string"""
        if bps >= 1_000_000_000:
            return f"{bps / 1_000_000_000:.1f}G"
        elif bps >= 1_000_000:
            return f"{bps / 1_000_000:.1f}M"
        elif bps >= 1_000:
            return f"{bps / 1_000:.1f}K"
        else:
            return f"{bps:.0f}"

    def _generate_svg(
        self,
        stats: TrafficStats,
        delta: TrafficDelta | None,
        inverse: bool = False,
        chart_type: str = "bar",
        history: list[TrafficDelta] | None = None,
        angle: float = 0.0,
    ) -> str:
        """Generate SVG widget based on chart_type"""
        if chart_type == "timeseries" and history:
            return self._generate_timeseries_svg(history, inverse, angle)
        else:
            return self._generate_bar_svg(delta, inverse, angle)

    def _generate_bar_svg(
        self,
        delta: TrafficDelta | None,
        inverse: bool = False,
        angle: float = 0.0,
    ) -> str:
        """Generate mini bar chart SVG widget with direction arrow"""
        rx_rate = delta.rx_bps if delta else 0
        tx_rate = delta.tx_bps if delta else 0

        # Calculate bar heights (max 40px)
        max_rate = max(rx_rate, tx_rate, 1)  # Avoid division by zero
        rx_height = int((rx_rate / max_rate) * 40) if max_rate > 0 else 2
        tx_height = int((tx_rate / max_rate) * 40) if max_rate > 0 else 2

        # Minimum height for visibility
        rx_height = max(rx_height, 2)
        tx_height = max(tx_height, 2)

        # Bar Y positions (bars grow upward from y=50)
        rx_y = 50 - rx_height
        tx_y = 50 - tx_height

        # Format rate labels
        rx_label = self._format_rate(rx_rate)
        tx_label = self._format_rate(tx_rate)

        # Direction arrow: rotated based on actual node positions
        # If inverse, reverse direction (+180°)
        arrow_angle = angle + 180 if inverse else angle
        # Arrow at top center (50, 6) to avoid overlapping bars
        # Smaller arrow: 6px long, 8px tall - fits between rate labels
        # Base edge has bright orange-red to indicate direction
        arrow = f'''<g transform="rotate({arrow_angle:.1f}, 50, 6)">
    <polygon points="56,6 50,2 50,10" fill="#ff8800" stroke="#cc6600" stroke-width="1"/>
    <line x1="50" y1="2" x2="50" y2="10" stroke="#ff4400" stroke-width="2"/>
  </g>'''

        svg = f'''<svg width="{WIDGET_WIDTH}" height="{WIDGET_HEIGHT}" xmlns="http://www.w3.org/2000/svg">
  <!-- Background -->
  <rect x="0" y="0" width="{WIDGET_WIDTH}" height="{WIDGET_HEIGHT}"
        fill="#1a1a2e" stroke="#4a4a6a" stroke-width="1" rx="3"/>

  <!-- Direction Arrow -->
  {arrow}

  <!-- RX Bar (green) -->
  <rect x="15" y="{rx_y}" width="30" height="{rx_height}"
        fill="#00ff88" opacity="0.8"/>

  <!-- TX Bar (blue) -->
  <rect x="55" y="{tx_y}" width="30" height="{tx_height}"
        fill="#00aaff" opacity="0.8"/>

  <!-- Labels -->
  <text x="30" y="57" font-family="monospace" font-size="7"
        fill="#888" text-anchor="middle">RX</text>
  <text x="70" y="57" font-family="monospace" font-size="7"
        fill="#888" text-anchor="middle">TX</text>

  <!-- Rate values -->
  <text x="30" y="8" font-family="monospace" font-size="7"
        fill="#00ff88" text-anchor="middle">{rx_label}</text>
  <text x="70" y="8" font-family="monospace" font-size="7"
        fill="#00aaff" text-anchor="middle">{tx_label}</text>

  <!-- Widget metadata (hidden) -->
  <desc>gns3-traffic-widget:proxy={self.proxy_id}</desc>
</svg>'''
        return svg

    def _generate_timeseries_svg(
        self,
        history: list[TrafficDelta],
        inverse: bool = False,
        angle: float = 0.0,
    ) -> str:
        """Generate time-series area chart SVG widget.

        Layout: TX (blue) above center line, RX (green) below.
        Time flows left-to-right (oldest on left, newest on right).
        """
        width, height = WIDGET_WIDTH, WIDGET_HEIGHT  # Same as bar widget (100x60)
        mid_y = height // 2  # Zero line at center (30)
        margin_x = 5
        margin_y = 5
        graph_width = width - 2 * margin_x  # 90
        graph_height = mid_y - margin_y  # 25 pixels for each direction

        # Need at least 2 points for a graph
        if len(history) < 2:
            # Return empty placeholder
            return f'''<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">
  <rect width="100%" height="100%" fill="#1a1a2e" stroke="#4a4a6a" stroke-width="1" rx="3"/>
  <line x1="{margin_x}" y1="{mid_y}" x2="{width-margin_x}" y2="{mid_y}" stroke="#444" stroke-width="1"/>
  <text x="{width//2}" y="{mid_y + 3}" font-family="monospace" font-size="8" fill="#666" text-anchor="middle">...</text>
  <desc>gns3-traffic-widget:proxy={self.proxy_id}</desc>
</svg>'''

        # Find max rate for scaling (use same scale for TX and RX for comparison)
        max_rate = max(
            max((d.tx_bps for d in history), default=1),
            max((d.rx_bps for d in history), default=1),
            1  # Minimum to avoid division by zero
        )

        # Build paths for TX (above) and RX (below)
        num_points = len(history)
        x_step = graph_width / (num_points - 1) if num_points > 1 else graph_width

        # TX path (above zero line - grows upward)
        tx_points = []
        for i, delta in enumerate(history):
            x = margin_x + i * x_step
            # Scale to graph_height, subtract from mid_y to grow upward
            y = mid_y - (delta.tx_bps / max_rate) * graph_height
            tx_points.append(f"{x:.1f},{y:.1f}")

        # Close TX path as area (down to zero line, back to start)
        tx_path = (
            f"M {margin_x},{mid_y} "
            f"L {' L '.join(tx_points)} "
            f"L {margin_x + (num_points - 1) * x_step},{mid_y} Z"
        )

        # RX path (below zero line - grows downward)
        rx_points = []
        for i, delta in enumerate(history):
            x = margin_x + i * x_step
            # Scale to graph_height, add to mid_y to grow downward
            y = mid_y + (delta.rx_bps / max_rate) * graph_height
            rx_points.append(f"{x:.1f},{y:.1f}")

        # Close RX path as area (up to zero line, back to start)
        rx_path = (
            f"M {margin_x},{mid_y} "
            f"L {' L '.join(rx_points)} "
            f"L {margin_x + (num_points - 1) * x_step},{mid_y} Z"
        )

        # Current values (latest point)
        latest = history[-1]
        tx_label = self._format_rate(latest.tx_bps)
        rx_label = self._format_rate(latest.rx_bps)

        # Direction arrow: rotated based on actual node positions
        # If inverse, reverse direction (+180°)
        arrow_angle = angle + 180 if inverse else angle
        # Arrow centered at widget center (50, 30), pointing right at 0°
        # Base edge has bright orange-red to indicate direction
        arrow = f'''<g transform="rotate({arrow_angle:.1f}, 50, 30)">
    <polygon points="60,30 50,24 50,36" fill="#ff8800" stroke="#cc6600" stroke-width="1"/>
    <line x1="50" y1="24" x2="50" y2="36" stroke="#ff4400" stroke-width="2"/>
  </g>'''

        svg = f'''<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">
  <!-- Background -->
  <rect width="100%" height="100%" fill="#1a1a2e" stroke="#4a4a6a" stroke-width="1" rx="3"/>

  <!-- Zero line -->
  <line x1="{margin_x}" y1="{mid_y}" x2="{width - margin_x}" y2="{mid_y}" stroke="#444" stroke-width="1"/>

  <!-- TX area (blue, above line) -->
  <path d="{tx_path}" fill="#00aaff" opacity="0.6"/>

  <!-- RX area (green, below line) -->
  <path d="{rx_path}" fill="#00ff88" opacity="0.6"/>

  <!-- Current value labels -->
  <text x="{width - 3}" y="10" font-family="monospace" font-size="7" fill="#00aaff" text-anchor="end">{tx_label}</text>
  <text x="{width - 3}" y="{height - 3}" font-family="monospace" font-size="7" fill="#00ff88" text-anchor="end">{rx_label}</text>

  <!-- Direction arrow -->
  {arrow}

  <!-- Widget metadata (hidden) -->
  <desc>gns3-traffic-widget:proxy={self.proxy_id}:timeseries</desc>
</svg>'''
        return svg

    # =========================================================================
    # Update Loop
    # =========================================================================

    async def _update_loop(self) -> None:
        """Background task to update all widgets every UPDATE_INTERVAL seconds"""
        verify_counter = 0
        while self._running:
            try:
                await asyncio.sleep(UPDATE_INTERVAL)
                if self._running:
                    await self._update_all_widgets()
                    # Verify widgets every 6 cycles (~90s) to reconcile orphans
                    verify_counter += 1
                    if verify_counter >= 6:
                        verify_counter = 0
                        await self._verify_widgets()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in update loop: {e}")

    @_serialize_widget_mutations
    async def _update_all_widgets(self) -> int:
        """Update SVG for all widgets with current traffic data"""
        updated = 0
        state_changed = False
        for widget in list(self.widgets.values()):
            try:
                try:
                    await self._get_owned_drawing(widget)
                except WidgetAuthorizationError:
                    # The local record no longer proves ownership. Leave the
                    # controller object untouched and stop managing it.
                    self.widgets.pop(widget.widget_id, None)
                    state_changed = True
                    continue
                except Exception as drawing_error:
                    if not self._is_not_found(drawing_error):
                        raise
                    try:
                        await self._get_link(widget.project_id, widget.link_id)
                    except Exception as link_error:
                        if self._is_not_found(link_error):
                            self.widgets.pop(widget.widget_id, None)
                            state_changed = True
                            continue
                        raise
                    new_drawing_id = await self._recreate_widget_drawing(widget)
                    if not new_drawing_id:
                        continue
                    widget.drawing_id = new_drawing_id
                    state_changed = True

                # Read current stats via ubridge TCP
                stats = await self._ubridge_get_stats(
                    widget.ubridge_port, widget.bridge_name
                )

                # Apply inverse flag (swap TX/RX if requested)
                if widget.inverse:
                    stats = self._swap_stats(stats)

                # Calculate delta from previous stats
                delta = self._calculate_delta(stats, widget.last_stats)

                # Add delta to history (circular buffer for time-series chart)
                if delta:
                    widget.history.append(delta)
                    # Trim to max_history
                    if len(widget.history) > widget.max_history:
                        widget.history = widget.history[-widget.max_history:]

                # Generate new SVG (based on chart_type)
                svg = self._generate_svg(
                    stats, delta,
                    inverse=widget.inverse,
                    chart_type=widget.chart_type,
                    history=widget.history,
                    angle=widget.angle,
                )

                # Update drawing in GNS3
                svg = self._mark_svg_owned(
                    svg, widget.widget_id, widget.project_id, widget.link_id
                )
                # Stats collection can take time; ownership must be read again
                # immediately before the background drawing mutation.
                await self._get_owned_drawing(widget)
                await self._update_drawing(
                    widget.project_id,
                    widget.drawing_id,
                    {"svg": svg}
                )

                # Update widget state
                widget.last_stats = stats
                widget.last_delta = delta
                widget.last_update = datetime.utcnow()
                updated += 1

            except Exception as e:
                logger.warning(f"Failed to update widget {widget.widget_id}: {e}")

        if updated > 0:
            logger.debug(f"Updated {updated} widgets")

        if updated > 0 or state_changed:
            self._save_state()

        return updated

    # =========================================================================
    # State Persistence
    # =========================================================================

    def _read_state_file(self) -> dict[str, Any]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(STATE_FILE, flags)
        except FileNotFoundError:
            return {"version": "3.0", "widgets": {}, "pending_creates": {}}
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_WIDGET_STATE_BYTES:
                raise ValueError("Widget state file is not a bounded regular file")
            with os.fdopen(descriptor, "rb") as state_file:
                descriptor = -1
                raw_data = state_file.read(MAX_WIDGET_STATE_BYTES + 1)
            if len(raw_data) > MAX_WIDGET_STATE_BYTES:
                raise ValueError("Widget state file exceeds its size limit")
            data = json.loads(raw_data.decode("utf-8"))
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        if (
            not isinstance(data, dict)
            or data.get("version") not in {"1.0", "2.0", "3.0"}
            or not isinstance(data.get("widgets"), dict)
            or not isinstance(data.get("pending_creates", {}), dict)
            or len(data["widgets"]) + len(data.get("pending_creates", {})) > 4096
        ):
            raise ValueError("Widget state file schema is invalid")
        data.setdefault("pending_creates", {})
        return data

    def _load_state(self) -> None:
        """Load widget state from JSON file"""
        try:
            data = self._read_state_file()
            for state_key, widget_data in data["widgets"].items():
                if not isinstance(widget_data, dict):
                    continue
                if widget_data.get("proxy_id") != self.proxy_id:
                    continue
                try:
                    project_id = self._require_allowed_project(widget_data.get("project_id"))
                    widget_id = _canonical_uuid(widget_data.get("widget_id"), "widget_id")
                    link_id = _canonical_uuid(widget_data.get("link_id"), "link_id")
                    drawing_id = _canonical_uuid(widget_data.get("drawing_id"), "drawing_id")
                    if state_key != widget_id:
                        continue
                    widget = WidgetInfo.model_validate(widget_data)
                    if (widget.project_id, widget.widget_id, widget.link_id, widget.drawing_id) != (
                        project_id, widget_id, link_id, drawing_id
                    ):
                        continue
                    self.widgets[widget_id] = widget
                except Exception:
                    continue
            for state_key, pending_data in data["pending_creates"].items():
                if not isinstance(pending_data, dict):
                    raise ValueError("Pending widget state is invalid")
                if pending_data.get("proxy_id") != self.proxy_id:
                    continue
                project_id = _canonical_uuid(
                    pending_data.get("project_id"), "project_id"
                )
                widget_id = _canonical_uuid(pending_data.get("widget_id"), "widget_id")
                link_id = _canonical_uuid(pending_data.get("link_id"), "link_id")
                if project_id not in self.allowed_project_ids:
                    continue
                if state_key != self._pending_create_key(project_id, link_id):
                    raise ValueError("Pending widget key does not match its target")
                pending_widget = WidgetInfo.model_validate(pending_data)
                if (
                    pending_widget.proxy_id != self.proxy_id
                    or pending_widget.project_id != project_id
                    or pending_widget.widget_id != widget_id
                    or pending_widget.link_id != link_id
                    or pending_widget.drawing_id != widget_id
                    or pending_widget.ownership_version != 2
                ):
                    raise ValueError("Pending widget state is inconsistent")
                self.pending_creates[state_key] = pending_widget
            logger.info(
                "Loaded %s scoped widget records and %s pending creates from state file",
                len(self.widgets),
                len(self.pending_creates),
            )
        except Exception:
            # Invalid or symlinked state is never used to authorize controller writes.
            logger.error("Widget state file is invalid; refusing to start widget manager")
            raise RuntimeError(
                "Widget state is invalid; refusing to enable widget mutations"
            ) from None

    def _save_state(self) -> bool:
        """Save widget state to JSON file"""
        temporary_path: str | None = None
        try:
            existing_data = self._read_state_file()
            widgets_dict = existing_data["widgets"]
            # Replace only this proxy's records in its authorized project scope;
            # records for other proxies or projects remain byte-for-byte data.
            widgets_dict = {
                key: value
                for key, value in widgets_dict.items()
                if not (
                    isinstance(value, dict)
                    and value.get("proxy_id") == self.proxy_id
                    and value.get("project_id") in self.allowed_project_ids
                )
            }
            pending_dict = {
                key: value
                for key, value in existing_data["pending_creates"].items()
                if not (
                    isinstance(value, dict)
                    and value.get("proxy_id") == self.proxy_id
                    and value.get("project_id") in self.allowed_project_ids
                )
            }
            for widget_id, widget in self.widgets.items():
                self._require_allowed_project(widget.project_id)
                if widget.proxy_id != self.proxy_id or widget.widget_id != widget_id:
                    raise ValueError("Widget state ownership is inconsistent")
                widgets_dict[widget_id] = widget.model_dump(mode="json")

            for state_key, widget in self.pending_creates.items():
                self._require_allowed_project(widget.project_id)
                if (
                    widget.proxy_id != self.proxy_id
                    or widget.ownership_version != 2
                    or widget.drawing_id != widget.widget_id
                    or state_key != self._pending_create_key(widget.project_id, widget.link_id)
                ):
                    raise ValueError("Pending widget state is inconsistent")
                pending_dict[state_key] = widget.model_dump(mode="json")

            if len(widgets_dict) + len(pending_dict) > 4096:
                raise ValueError("Widget state exceeds its record limit")

            data = {
                "version": "3.0",
                "widgets": widgets_dict,
                "pending_creates": pending_dict,
            }
            serialized = json.dumps(data, indent=2, ensure_ascii=True).encode("utf-8")
            if len(serialized) > MAX_WIDGET_STATE_BYTES:
                raise ValueError("Widget state exceeds configured file limit")

            directory = os.path.dirname(STATE_FILE)
            os.makedirs(directory, mode=0o700, exist_ok=True)
            temporary_path = os.path.join(
                directory, f".widgets-{uuid.uuid4().hex}.tmp"
            )
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(temporary_path, flags, 0o600)
            with os.fdopen(descriptor, "wb") as state_file:
                state_file.write(serialized)
                state_file.flush()
                os.fsync(state_file.fileno())
            os.replace(temporary_path, STATE_FILE)
            temporary_path = None
            if hasattr(os, "O_DIRECTORY"):
                directory_descriptor = os.open(
                    directory, os.O_RDONLY | os.O_DIRECTORY
                )
                try:
                    os.fsync(directory_descriptor)
                finally:
                    os.close(directory_descriptor)
            self._state_persistence_ok = True
            return True
        except Exception:
            logger.warning("Failed to save widget state")
            self._state_persistence_ok = False
            return False
        finally:
            if temporary_path is not None:
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass

    @_serialize_widget_mutations
    async def _verify_widgets(self) -> None:
        """Reconcile scoped records without treating unknown errors as absence."""
        recreated = 0
        pending_resolved = 0
        to_remove: list[str] = []

        for state_key, pending in list(self.pending_creates.items()):
            try:
                matches = await self._find_widget_drawings(
                    pending.project_id, pending.link_id, pending.widget_id
                )
            except Exception as error:
                logger.warning(
                    "Pending widget create state is unknown (%s)", type(error).__name__
                )
                continue
            if len(matches) != 1:
                if len(matches) > 1:
                    logger.warning("Pending widget create has multiple signed drawings")
                continue
            current = self.widgets.get(pending.widget_id)
            if current is not None:
                if (
                    current.ownership_version != 2
                    or current.proxy_id != self.proxy_id
                    or current.project_id != pending.project_id
                    or current.link_id != pending.link_id
                ):
                    logger.warning("Pending widget create conflicts with managed state")
                    continue
                current.drawing_id = matches[0]["drawing_id"]
            else:
                if any(
                    item.project_id == pending.project_id
                    and item.link_id == pending.link_id
                    for item in self.widgets.values()
                ):
                    logger.warning("Pending widget create conflicts with managed state")
                    continue
                pending.drawing_id = matches[0]["drawing_id"]
                self.widgets[pending.widget_id] = pending
            del self.pending_creates[state_key]
            pending_resolved += 1

        for widget_id, widget in list(self.widgets.items()):
            if widget.ownership_version != 2:
                # Pre-H1h state has no authenticated marker; leave controller
                # drawings untouched and never recreate a missing legacy one.
                to_remove.append(widget_id)
                continue
            try:
                await self._get_link(widget.project_id, widget.link_id)
            except Exception as link_error:
                if not self._is_not_found(link_error):
                    logger.warning("Widget link state is unknown; preserving local record")
                    continue

                # The link is absent. Delete only the exact drawing whose
                # authenticated marker proves this proxy/widget owns it.
                try:
                    drawing = await self._get_drawing(widget.project_id, widget.drawing_id)
                except Exception as drawing_error:
                    if self._is_not_found(drawing_error):
                        to_remove.append(widget_id)
                    else:
                        logger.warning("Orphan drawing state is unknown; preserving local record")
                    continue

                if not self._drawing_is_owned(drawing, widget):
                    # Legacy, edited, or foreign drawings are never adopted or
                    # removed based on a stale local widget record.
                    to_remove.append(widget_id)
                    continue
                try:
                    await self._delete_drawing(widget.project_id, widget.drawing_id)
                except Exception as delete_error:
                    if not self._is_not_found(delete_error):
                        logger.warning("Owned orphan drawing could not be removed; preserving state")
                        continue
                to_remove.append(widget_id)
                continue

            try:
                drawing = await self._get_drawing(widget.project_id, widget.drawing_id)
            except Exception as drawing_error:
                if not self._is_not_found(drawing_error):
                    logger.warning("Widget drawing state is unknown; preserving local record")
                    continue
                new_drawing_id = await self._recreate_widget_drawing(widget)
                if new_drawing_id:
                    widget.drawing_id = new_drawing_id
                    recreated += 1
                else:
                    # A failed create/reconcile is uncertain; retain the old
                    # record so a later pass can inspect it again.
                    continue
            else:
                if not self._drawing_is_owned(drawing, widget):
                    to_remove.append(widget_id)

        for widget_id in to_remove:
            if widget_id in self.widgets:
                del self.widgets[widget_id]
                logger.warning("Stopped managing a widget without verified ownership")

        if recreated > 0 or to_remove or pending_resolved > 0:
            self._save_state()

    async def _recreate_widget_drawing(self, widget: WidgetInfo) -> str | None:
        """Recreate a missing drawing for a widget. Returns new drawing_id or None."""
        try:
            self._require_allowed_project(widget.project_id)
            if widget.ownership_version != 2:
                return None
            pending_key = self._pending_create_key(widget.project_id, widget.link_id)
            existing = await self._find_widget_drawings(
                widget.project_id, widget.link_id, widget.widget_id
            )
            if len(existing) == 1:
                if pending_key in self.pending_creates:
                    widget.drawing_id = existing[0]["drawing_id"]
                    self.pending_creates.pop(pending_key, None)
                    self._save_state()
                return existing[0]["drawing_id"]
            if len(existing) > 1:
                logger.warning("Multiple signed drawings exist for a widget; recovery stopped")
                return None
            # An unresolved create intent blocks another POST, including after a
            # restart or a delayed controller read-after-write.
            if pending_key in self.pending_creates:
                return None

            # Get current stats to generate SVG
            stats = await self._ubridge_get_stats(widget.ubridge_port, widget.bridge_name)

            if widget.inverse:
                stats = self._swap_stats(stats)

            # Generate SVG with current state
            svg = self._generate_svg(
                stats, None,
                inverse=widget.inverse,
                chart_type=widget.chart_type,
                history=widget.history,
                angle=widget.angle,
            )
            svg = self._mark_svg_owned(
                svg, widget.widget_id, widget.project_id, widget.link_id
            )

            # Create new drawing in GNS3
            drawing_data = {
                "x": widget.x,
                "y": widget.y,
                "z": 100,
                "svg": svg,
                "rotation": 0,
                "locked": False,
            }
            pending = widget.model_copy(deep=True)
            pending.drawing_id = pending.widget_id
            self.pending_creates[pending_key] = pending
            if not self._save_state():
                self.pending_creates.pop(pending_key, None)
                return None

            # Recheck immediately before the POST to reduce duplicate recovery
            # if another controller action recreated this marker meanwhile.
            existing = await self._find_widget_drawings(
                widget.project_id, widget.link_id, widget.widget_id
            )
            if len(existing) == 1:
                widget.drawing_id = existing[0]["drawing_id"]
                self.pending_creates.pop(pending_key, None)
                self._save_state()
                return existing[0]["drawing_id"]
            if len(existing) > 1:
                logger.warning("Multiple signed drawings exist for a widget; recovery stopped")
                return None

            try:
                drawing = await self._create_drawing(widget.project_id, drawing_data)
                drawing_id = _canonical_uuid(drawing.get("drawing_id"), "drawing_id")
                if self._drawing_is_owned(drawing, widget):
                    widget.drawing_id = drawing_id
                    self.pending_creates.pop(pending_key, None)
                    self._save_state()
                    return drawing_id
            except Exception:
                pass

            # A timeout or malformed response can follow a successful create.
            # Adopt only one drawing with the exact authenticated widget marker.
            matches = await self._find_widget_drawings(
                widget.project_id, widget.link_id, widget.widget_id
            )
            if len(matches) == 1:
                widget.drawing_id = matches[0]["drawing_id"]
                self.pending_creates.pop(pending_key, None)
                self._save_state()
                return matches[0]["drawing_id"]
            if len(matches) > 1:
                logger.warning("Widget recreation is ambiguous; local state was preserved")
            else:
                logger.warning("Widget recreation could not be verified; local state was preserved")
            return None

        except Exception as e:
            logger.warning("Failed to recreate drawing (%s)", type(e).__name__)
            return None

    # =========================================================================
    # GNS3 API Integration
    # =========================================================================

    async def _authenticate(self) -> None:
        """Set the configured bearer credential or obtain a password JWT."""
        if self.controller.api_key:
            self.bearer_token = self.controller.api_key
            return

        url = f"{self.controller.base_url}/v3/access/users/authenticate"
        try:
            assert self._http_client is not None
            response = await self._http_client.post(
                url,
                json={
                    "username": self.controller.username,
                    "password": self.controller.password,
                },
            )
            response.raise_for_status()
            self.bearer_token = response.json().get("access_token")
            logger.info("Authenticated with GNS3 server")
        except Exception:
            logger.error("GNS3 controller authentication failed")
            raise RuntimeError("Controller authentication failed") from None

    def _get_headers(self) -> dict[str, str]:
        """Get HTTP headers with the configured GNS3 bearer credential."""
        return {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
        }

    async def _create_drawing(
        self,
        project_id: str,
        drawing_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Create a drawing in GNS3"""
        project_id = self._require_allowed_project(project_id)
        url = f"{self.controller.base_url}/v3/projects/{project_id}/drawings"
        assert self._http_client is not None
        response = await self._http_client.post(
            url,
            headers=self._get_headers(),
            json=drawing_data,
        )
        response.raise_for_status()
        return response.json()

    async def _update_drawing(
        self,
        project_id: str,
        drawing_id: str,
        drawing_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Update a drawing in GNS3"""
        project_id = self._require_allowed_project(project_id)
        drawing_id = _canonical_uuid(drawing_id, "drawing_id")
        url = f"{self.controller.base_url}/v3/projects/{project_id}/drawings/{drawing_id}"
        assert self._http_client is not None
        response = await self._http_client.put(
            url,
            headers=self._get_headers(),
            json=drawing_data,
        )
        response.raise_for_status()
        return response.json()

    async def _delete_drawing(self, project_id: str, drawing_id: str) -> None:
        """Delete a drawing from GNS3"""
        project_id = self._require_allowed_project(project_id)
        drawing_id = _canonical_uuid(drawing_id, "drawing_id")
        url = f"{self.controller.base_url}/v3/projects/{project_id}/drawings/{drawing_id}"
        assert self._http_client is not None
        response = await self._http_client.delete(
            url,
            headers=self._get_headers(),
        )
        response.raise_for_status()

    async def _get_drawing(
        self,
        project_id: str,
        drawing_id: str,
    ) -> dict[str, Any]:
        """Get a drawing from GNS3"""
        project_id = self._require_allowed_project(project_id)
        drawing_id = _canonical_uuid(drawing_id, "drawing_id")
        url = f"{self.controller.base_url}/v3/projects/{project_id}/drawings/{drawing_id}"
        assert self._http_client is not None
        response = await self._http_client.get(
            url,
            headers=self._get_headers(),
        )
        response.raise_for_status()
        drawing = response.json()
        if not isinstance(drawing, dict):
            raise ValueError("Controller returned an invalid drawing record")
        returned_id = drawing.get("drawing_id")
        if returned_id is not None and _canonical_uuid(returned_id, "drawing_id") != drawing_id:
            raise ValueError("Controller returned a different drawing identifier")
        return drawing

    async def _get_project_nodes(self, project_id: str) -> list[dict[str, Any]]:
        project_id = self._require_allowed_project(project_id)
        url = f"{self.controller.base_url}/v3/projects/{project_id}/nodes"
        assert self._http_client is not None
        response = await self._http_client.get(url, headers=self._get_headers())
        response.raise_for_status()
        nodes = response.json()
        if not isinstance(nodes, list):
            raise ValueError("Controller returned an invalid node inventory")
        return [node for node in nodes if isinstance(node, dict)]

    async def _list_drawings(self, project_id: str) -> list[dict[str, Any]]:
        project_id = self._require_allowed_project(project_id)
        url = f"{self.controller.base_url}/v3/projects/{project_id}/drawings"
        assert self._http_client is not None
        response = await self._http_client.get(url, headers=self._get_headers())
        response.raise_for_status()
        drawings = response.json()
        if not isinstance(drawings, list):
            raise ValueError("Controller returned an invalid drawing inventory")
        return [drawing for drawing in drawings if isinstance(drawing, dict)]

    async def _find_widget_drawings(
        self, project_id: str, link_id: str, widget_id: str
    ) -> list[dict[str, Any]]:
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        widget_id = _canonical_uuid(widget_id, "widget_id")
        matches: list[dict[str, Any]] = []
        for drawing in await self._list_drawings(project_id):
            svg = drawing.get("svg")
            if not isinstance(svg, str):
                continue
            if self._verified_marker_ids(svg, project_id, link_id) != [widget_id]:
                continue
            try:
                drawing_id = _canonical_uuid(drawing.get("drawing_id"), "drawing_id")
            except ValueError:
                continue
            matches.append({**drawing, "drawing_id": drawing_id})
        return matches

    async def _get_link_midpoint(
        self,
        project_id: str,
        link_id: str,
    ) -> dict[str, int]:
        """Get the midpoint position of a link for widget placement"""
        project_id = self._require_allowed_project(project_id)
        link_id = _canonical_uuid(link_id, "link_id")
        # Get link details
        link = await self._get_link(project_id, link_id)

        # Get node positions for both endpoints
        nodes = link.get("nodes", [])
        if len(nodes) < 2:
            return {"x": 0, "y": 0}

        centers = []
        for node_ref in nodes[:2]:
            node_id = _canonical_uuid(node_ref.get("node_id"), "node_id")
            node_url = f"{self.controller.base_url}/v3/projects/{project_id}/nodes/{node_id}"
            assert self._http_client is not None
            node_response = await self._http_client.get(
                node_url,
                headers=self._get_headers(),
            )
            node_response.raise_for_status()
            node = node_response.json()
            # Calculate node center based on icon size
            icon_size = _get_icon_size(node.get("symbol"))
            center_x = node.get("x", 0) + icon_size // 2
            center_y = node.get("y", 0) + icon_size // 2
            centers.append((center_x, center_y))

        # Calculate midpoint between node centers
        mid_x = int((centers[0][0] + centers[1][0]) / 2)
        mid_y = int((centers[0][1] + centers[1][1]) / 2)

        # Calculate angle from node1 to node2 (degrees, 0° = right)
        dx = centers[1][0] - centers[0][0]
        dy = centers[1][1] - centers[0][1]
        angle = math.degrees(math.atan2(dy, dx))

        return {"x": mid_x, "y": mid_y, "angle": angle}

    async def get_topology(self, project_id: str) -> TopologyInfo:
        """Get project topology for web UI"""
        project_id = self._require_allowed_project(project_id)
        assert self._http_client is not None

        # Get project info
        project_url = f"{self.controller.base_url}/v3/projects/{project_id}"
        project_response = await self._http_client.get(
            project_url,
            headers=self._get_headers(),
        )
        project_response.raise_for_status()
        project = project_response.json()
        if not isinstance(project, dict):
            raise ValueError("Controller returned an invalid project record")
        returned_project_id = project.get("project_id")
        if returned_project_id is not None and self._require_allowed_project(returned_project_id) != project_id:
            raise ValueError("Controller returned a different project identifier")

        # Return only fields needed by the UI; controller properties may contain
        # credentials, startup configuration, environment values, and paths.
        source_nodes = await self._get_project_nodes(project_id)
        nodes: list[dict[str, Any]] = []
        allowed_node_ids: set[str] = set()
        for node in source_nodes:
            try:
                node_id = _canonical_uuid(node.get("node_id"), "node_id")
            except ValueError:
                continue
            name = node.get("name")
            x = node.get("x", 0)
            y = node.get("y", 0)
            if not isinstance(name, str):
                continue
            x = x if isinstance(x, int) and not isinstance(x, bool) else 0
            y = y if isinstance(y, int) and not isinstance(y, bool) else 0
            symbol = node.get("symbol")
            nodes.append({
                "node_id": node_id,
                "name": name[:256],
                "x": x,
                "y": y,
                "icon_size": _get_icon_size(symbol if isinstance(symbol, str) else None),
            })
            allowed_node_ids.add(node_id)

        # Get links
        links_url = f"{self.controller.base_url}/v3/projects/{project_id}/links"
        links_response = await self._http_client.get(
            links_url,
            headers=self._get_headers(),
        )
        links_response.raise_for_status()
        source_links = links_response.json()
        if not isinstance(source_links, list):
            raise ValueError("Controller returned an invalid link inventory")
        links: list[dict[str, Any]] = []
        for link in source_links:
            if not isinstance(link, dict):
                continue
            try:
                link_id = _canonical_uuid(link.get("link_id"), "link_id")
            except ValueError:
                continue
            endpoints = link.get("nodes")
            if not isinstance(endpoints, list) or len(endpoints) != 2:
                continue
            safe_endpoints: list[dict[str, Any]] = []
            valid = True
            for endpoint in endpoints:
                if not isinstance(endpoint, dict):
                    valid = False
                    break
                try:
                    node_id = _canonical_uuid(endpoint.get("node_id"), "node_id")
                except ValueError:
                    valid = False
                    break
                if node_id not in allowed_node_ids:
                    valid = False
                    break
                safe_endpoint: dict[str, Any] = {"node_id": node_id}
                for field_name in ("adapter_number", "port_number"):
                    value = endpoint.get(field_name)
                    if isinstance(value, int) and not isinstance(value, bool):
                        safe_endpoint[field_name] = value
                linksafe = safe_endpoint
                safe_endpoints.append(linksafe)
            if valid:
                links.append({"link_id": link_id, "nodes": safe_endpoints})

        # Get widgets for this project
        widgets = [
            self.public_widget(w)
            for w in self.widgets.values()
            if w.project_id == project_id
        ]

        return TopologyInfo(
            project_id=project_id,
            project_name=(project.get("name")[:256] if isinstance(project.get("name"), str) else "Unknown"),
            nodes=nodes,
            links=links,
            widgets=widgets,
        )

    async def get_projects(self) -> list[dict[str, Any]]:
        """Get list of GNS3 projects"""
        assert self._http_client is not None
        url = f"{self.controller.base_url}/v3/projects"
        response = await self._http_client.get(
            url,
            headers=self._get_headers(),
        )
        response.raise_for_status()
        projects = response.json()
        if not isinstance(projects, list):
            raise ValueError("Controller returned an invalid project inventory")
        safe_projects: list[dict[str, Any]] = []
        for project in projects:
            if not isinstance(project, dict):
                continue
            try:
                project_id = self._require_allowed_project(project.get("project_id"))
            except (ValueError, WidgetAuthorizationError):
                continue
            name = project.get("name")
            status_value = project.get("status")
            safe_projects.append({
                "project_id": project_id,
                "name": name[:256] if isinstance(name, str) else "Unknown",
                "status": status_value if status_value in {"opened", "closed"} else "unknown",
            })
        return safe_projects
