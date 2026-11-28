"""
Pydantic models for SSH proxy service

Shared data models for API requests/responses and internal state management.
"""

from datetime import datetime
from typing import Dict, List, Literal, Optional, Any
import regex
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .ssh_limits import (
    MAX_BUFFER_PAGES,
    MAX_CLEANUP_TARGETS,
    MAX_COMMAND_UTF8_BYTES,
    MAX_CONFIG_COMMANDS,
    MAX_CONFIG_LINE_UTF8_BYTES,
    MAX_CONFIG_TOTAL_UTF8_BYTES,
    MAX_CONTEXT_LINES,
    MAX_DEVICE_TYPE_CHARS,
    MAX_EXPECT_PATTERN_CHARS,
    MAX_HOST_CHARS,
    MAX_LAST_READ_SECONDS,
    MAX_NODE_NAME_CHARS,
    MAX_READ_TIMEOUT_SECONDS,
    MAX_SECRET_UTF8_BYTES,
    MAX_SESSION_TIMEOUT_SECONDS,
    MAX_USERNAME_CHARS,
    MAX_WAIT_TIMEOUT_SECONDS,
    MIN_LAST_READ_SECONDS,
    MIN_READ_TIMEOUT_SECONDS,
    MIN_SESSION_TIMEOUT_SECONDS,
    is_safe_netmiko_expect_pattern,
    utf8_size,
)


# ============================================================================
# SSH Device Configuration
# ============================================================================

class SSHDeviceConfig(BaseModel):
    """Netmiko device configuration dictionary"""
    model_config = ConfigDict(extra="forbid", strict=True)

    device_type: str = Field(
        ...,
        min_length=1,
        max_length=MAX_DEVICE_TYPE_CHARS,
        pattern=r"^[A-Za-z0-9_.-]+$",
        description="Netmiko device type (cisco_ios, juniper, arista_eos, etc.)"
    )
    host: str = Field(..., min_length=1, max_length=MAX_HOST_CHARS, description="Device IP address or hostname")
    username: str = Field(..., min_length=1, max_length=MAX_USERNAME_CHARS, description="SSH username")
    password: str = Field(..., min_length=1, max_length=MAX_SECRET_UTF8_BYTES, description="SSH password")
    port: int = Field(default=22, ge=1, le=65535, description="SSH port")
    secret: str = Field(default="", max_length=MAX_SECRET_UTF8_BYTES, description="Enable secret (optional)")

    @field_validator("host", "username", "password", "secret")
    @classmethod
    def validate_connection_text(cls, value: str) -> str:
        if any(char in value for char in ("\x00", "\r", "\n")):
            raise ValueError("SSH connection fields cannot contain NUL or line breaks")
        if utf8_size(value) > MAX_SECRET_UTF8_BYTES:
            raise ValueError("SSH connection field exceeds the UTF-8 byte limit")
        return value

    @field_validator("host")
    @classmethod
    def validate_host_whitespace(cls, value: str) -> str:
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("SSH host cannot contain whitespace or control characters")
        return value


# ============================================================================
# Job Models (Command History)
# ============================================================================

class Job(BaseModel):
    """Command execution job with full output and metadata"""
    job_id: str = Field(..., description="Unique job identifier (UUID)")
    node_name: str = Field(..., description="Node/device name")
    project_id: Optional[str] = Field(default=None, description="Project scope; null identifies a legacy unscoped session")
    command: str = Field(..., description="Command that was executed")
    output: str = Field(default="", description="Full command output")
    output_truncated: bool = Field(default=False, description="Whether output was truncated to the proxy byte limit")
    output_evicted: bool = Field(default=False, description="Whether retained output was evicted to enforce the session byte budget")
    status: Literal["running", "completed", "failed"] = Field(
        ...,
        description="Job execution status"
    )
    error: Optional[str] = Field(default=None, description="Error message if failed")
    started_at: datetime = Field(..., description="Job start timestamp (UTC)")
    completed_at: Optional[datetime] = Field(
        default=None,
        description="Job completion timestamp (UTC)"
    )
    execution_time: Optional[float] = Field(
        default=None,
        description="Execution time in seconds"
    )
    sequence_number: int = Field(..., description="Execution order (0, 1, 2, ...)")


class JobStatusResponse(BaseModel):
    """Scoped job status; sensitive command output is returned only on request."""
    job_id: str = Field(..., description="Unique job identifier (UUID)")
    node_name: str = Field(..., description="Node/device that owns the job")
    project_id: Optional[str] = Field(default=None, description="Project scope; null identifies a legacy unscoped session")
    status: Literal["running", "completed", "failed"]
    started_at: datetime
    completed_at: Optional[datetime] = None
    execution_time: Optional[float] = None
    output_truncated: bool = Field(default=False, description="Whether retained output was truncated")
    output_evicted: bool = Field(default=False, description="Whether retained output was evicted to enforce the session byte budget")
    output_size_bytes: int = Field(..., ge=0, description="UTF-8 bytes of output retained by the proxy")
    output: Optional[str] = Field(default=None, description="Included only when include_output=true")
    error: Optional[str] = Field(default=None, description="Included only when include_output=true")


class JobSummary(BaseModel):
    """Abbreviated job info for history listings"""
    job_id: str
    command: str
    status: Literal["running", "completed", "failed"]
    started_at: datetime
    completed_at: Optional[datetime]
    execution_time: Optional[float]
    output_size: int = Field(description="Output size in bytes")
    output_truncated: bool = Field(default=False, description="Whether output was truncated or discarded")
    output_evicted: bool = Field(default=False, description="Whether output text was evicted while metadata was retained")


# ============================================================================
# API Request Models
# ============================================================================

class ConfigureSSHRequest(BaseModel):
    """Request to configure SSH session"""
    model_config = ConfigDict(extra="forbid", strict=True)

    node_name: str = Field(..., min_length=1, max_length=MAX_NODE_NAME_CHARS, description="Unique node identifier")
    device: SSHDeviceConfig = Field(..., description="SSH device configuration")
    persist: bool = Field(
        default=True,
        description="Deprecated compatibility input; guest credentials are not saved for reconnection"
    )
    force_recreate: bool = Field(
        default=False,
        description="Explicitly replace an existing session, including one bound to a different target/configuration"
    )
    session_timeout: int = Field(
        default=14400,
        ge=MIN_SESSION_TIMEOUT_SECONDS,
        le=MAX_SESSION_TIMEOUT_SECONDS,
        description="Session timeout in seconds (default: 4 hours = 14400s)"
    )


class SendCommandRequest(BaseModel):
    """Request to send command via SSH"""
    model_config = ConfigDict(extra="forbid", strict=True)

    node_name: str = Field(..., min_length=1, max_length=MAX_NODE_NAME_CHARS)
    command: str = Field(..., min_length=1, max_length=MAX_COMMAND_UTF8_BYTES)
    expect_string: Optional[str] = Field(
        default=None,
        max_length=MAX_EXPECT_PATTERN_CHARS,
        description=(
            "Conservative regex subset for Netmiko prompt matching (overrides prompt detection); "
            "max 256 chars, at most one quantifier, no groups/alternation/lookarounds/backreferences. "
            "Netmiko does not expose a per-match regex timeout."
        )
    )
    read_timeout: float = Field(
        default=30.0,
        ge=MIN_READ_TIMEOUT_SECONDS,
        le=MAX_READ_TIMEOUT_SECONDS,
        description="Max time to wait for output (seconds)"
    )
    wait_timeout: int = Field(
        default=30,
        ge=0,
        le=MAX_WAIT_TIMEOUT_SECONDS,
        description="Time to poll before returning job_id (seconds)"
    )
    strip_prompt: bool = Field(default=True, description="Remove trailing prompt")
    strip_command: bool = Field(default=True, description="Remove command echo")

    @field_validator("command")
    @classmethod
    def validate_command_text(cls, value: str) -> str:
        if utf8_size(value) > MAX_COMMAND_UTF8_BYTES or any(char in value for char in ("\x00", "\r", "\n")):
            raise ValueError("Command exceeds its byte limit or contains a line break")
        return value

    @field_validator("expect_string")
    @classmethod
    def validate_expect_pattern(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not is_safe_netmiko_expect_pattern(value):
            raise ValueError("expect_string is invalid or outside the bounded pattern subset")
        return value


class SendConfigSetRequest(BaseModel):
    """Request to send configuration commands"""
    model_config = ConfigDict(extra="forbid", strict=True)

    node_name: str = Field(..., min_length=1, max_length=MAX_NODE_NAME_CHARS)
    config_commands: List[str] = Field(
        ...,
        min_length=1,
        max_length=MAX_CONFIG_COMMANDS,
        description="List of configuration commands"
    )
    wait_timeout: int = Field(default=30, ge=0, le=MAX_WAIT_TIMEOUT_SECONDS, description="Adaptive async timeout")
    exit_config_mode: bool = Field(
        default=True,
        description="Exit configuration mode after commands"
    )

    @field_validator("config_commands")
    @classmethod
    def validate_config_commands(cls, commands: List[str]) -> List[str]:
        total_bytes = 0
        for command in commands:
            command_bytes = utf8_size(command)
            if command_bytes > MAX_CONFIG_LINE_UTF8_BYTES:
                raise ValueError("A configuration line exceeds its UTF-8 byte limit")
            if any(char in command for char in ("\x00", "\r", "\n")):
                raise ValueError("Configuration lines cannot contain NUL or line breaks")
            total_bytes += command_bytes
        if total_bytes > MAX_CONFIG_TOTAL_UTF8_BYTES:
            raise ValueError("Configuration exceeds its total UTF-8 byte limit")
        return commands


class ReadBufferRequest(BaseModel):
    """Request to read SSH buffer with optional grep filtering"""
    model_config = ConfigDict(extra="forbid", strict=True)

    node_name: str = Field(..., min_length=1, max_length=MAX_NODE_NAME_CHARS, description="Node identifier")
    mode: Literal["diff", "last_page", "num_pages", "all"] = Field(
        default="diff",
        description="Output mode: diff, last_page, num_pages, all"
    )
    pages: int = Field(
        default=1,
        ge=1,
        le=MAX_BUFFER_PAGES,
        description="Number of pages (only with mode='num_pages')"
    )
    pattern: Optional[str] = Field(
        default=None,
        max_length=MAX_EXPECT_PATTERN_CHARS,
        description="Regex pattern to filter output (grep-style)"
    )
    case_insensitive: bool = Field(
        default=False,
        description="Ignore case when matching (grep -i)"
    )
    invert: bool = Field(
        default=False,
        description="Return non-matching lines (grep -v)"
    )
    before: int = Field(
        default=0,
        ge=0,
        le=MAX_CONTEXT_LINES,
        description="Lines of context before match (grep -B)"
    )
    after: int = Field(
        default=0,
        ge=0,
        le=MAX_CONTEXT_LINES,
        description="Lines of context after match (grep -A)"
    )
    context: int = Field(
        default=0,
        ge=0,
        le=MAX_CONTEXT_LINES,
        description="Lines of context before AND after (grep -C, overrides before/after)"
    )

    @field_validator("pattern")
    @classmethod
    def validate_filter_pattern_text(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and any(char in value for char in ("\x00", "\r", "\n")):
            raise ValueError("Regex filter cannot contain NUL or line breaks")
        if value is not None:
            try:
                regex.compile(value)
            except regex.error:
                raise ValueError("Invalid regex filter") from None
        return value


class SendCommandTimingRequest(BaseModel):
    """Request to send command with timing-based detection"""
    model_config = ConfigDict(extra="forbid", strict=True)

    node_name: str = Field(..., min_length=1, max_length=MAX_NODE_NAME_CHARS)
    command: str = Field(..., min_length=1, max_length=MAX_COMMAND_UTF8_BYTES)
    last_read: float = Field(
        default=2.0,
        ge=MIN_LAST_READ_SECONDS,
        le=MAX_LAST_READ_SECONDS,
        description="Time to wait after last data received (seconds)"
    )
    read_timeout: float = Field(
        default=120.0,
        ge=MIN_READ_TIMEOUT_SECONDS,
        le=MAX_READ_TIMEOUT_SECONDS,
        description="Absolute timeout for reading (seconds)"
    )
    wait_timeout: int = Field(default=30, ge=0, le=MAX_WAIT_TIMEOUT_SECONDS, description="Adaptive async timeout")

    @field_validator("command")
    @classmethod
    def validate_timing_command_text(cls, value: str) -> str:
        if utf8_size(value) > MAX_COMMAND_UTF8_BYTES or any(char in value for char in ("\x00", "\r", "\n")):
            raise ValueError("Command exceeds its byte limit or contains a line break")
        return value


class CleanupRequest(BaseModel):
    """Request to cleanup SSH sessions"""
    model_config = ConfigDict(extra="forbid", strict=True)

    keep_nodes: List[str] = Field(
        default_factory=list,
        max_length=MAX_CLEANUP_TARGETS,
        description="Node names to preserve"
    )
    clean_all: bool = Field(
        default=False,
        description="Clean all sessions (ignores keep_nodes)"
    )

    @field_validator("keep_nodes")
    @classmethod
    def validate_keep_nodes(cls, nodes: List[str]) -> List[str]:
        if any(not node or len(node) > MAX_NODE_NAME_CHARS for node in nodes):
            raise ValueError("Cleanup targets must be non-empty node names within the size limit")
        return nodes


# ============================================================================
# API Response Models
# ============================================================================

class ConfigureSSHResponse(BaseModel):
    """Response from SSH configuration"""
    session_id: str
    node_name: str
    project_id: Optional[str] = None
    connected: bool
    device_type: str
    host: str
    version: str = Field(description="SSH proxy service version")


class CommandResponse(BaseModel):
    """Response from command execution (adaptive async)"""
    node_name: str = Field(..., description="Node/device that owns the command job")
    project_id: Optional[str] = Field(default=None, description="Project scope; null identifies a legacy unscoped session")
    completed: bool = Field(description="Whether command finished in wait_timeout")
    job_id: str = Field(description="Job ID for history/polling")
    output: str = Field(default="", description="Command output (if completed)")
    output_truncated: bool = Field(default=False, description="Whether output was truncated to the proxy byte limit")
    execution_time: Optional[float] = Field(
        default=None,
        description="Execution time in seconds (if completed)"
    )
    started_at: datetime = Field(description="When command started")
    completed_at: Optional[datetime] = Field(
        default=None,
        description="When command completed (if finished)"
    )
    message: Optional[str] = Field(
        default=None,
        description="Message if not completed (e.g., polling instructions)"
    )
    # Error fields (v0.1.6)
    error: Optional[str] = Field(
        default=None,
        description="Error message if command failed"
    )
    error_code: Optional[str] = Field(
        default=None,
        description="Machine-readable error code (SSH_DISCONNECTED, TIMEOUT, etc.)"
    )
    suggested_action: Optional[str] = Field(
        default=None,
        description="Suggested fix for the error"
    )


class BufferResponse(BaseModel):
    """Response from buffer read"""
    node_name: str = Field(..., description="Node/device whose buffer was read")
    project_id: Optional[str] = Field(default=None, description="Project scope; null identifies a legacy unscoped session")
    output: str = Field(description="Buffer content (based on mode)")
    output_truncated: bool = Field(default=False, description="Whether output was truncated to the proxy byte limit")
    buffer_retention_truncated: bool = Field(
        default=False,
        description="Whether older buffer content was discarded to enforce the session byte limit.",
    )
    diff_cursor_advanced: Optional[bool] = Field(
        default=None,
        description="For diff reads, whether the unread cursor advanced; false means a truncated filtered response can be retried or narrowed.",
    )
    buffer_size: int = Field(description="Total buffer size in bytes")


class HistoryResponse(BaseModel):
    """Response from command history listing"""
    node_name: str
    project_id: Optional[str] = None
    total_commands: int = Field(description="Total commands executed")
    jobs: List[JobSummary] = Field(description="Job summaries in execution order")


class SessionStatusResponse(BaseModel):
    """Response from session status check"""
    connected: bool
    node_name: str
    project_id: Optional[str] = Field(default=None, description="Project scope; null identifies a legacy unscoped session")
    session_id: Optional[str]
    device_type: Optional[str]
    host: Optional[str]
    buffer_size: int
    total_commands: int
    created_at: Optional[datetime]
    persist: bool = Field(
        default=False,
        description="Always false: guest credentials are not saved for reconnect",
    )


class DisconnectResponse(BaseModel):
    """Idempotent response from a per-node SSH session disconnect."""

    node_name: str
    project_id: Optional[str] = None
    status: Literal["disconnected", "already_disconnected"]


class CleanupResponse(BaseModel):
    """Response from session cleanup"""
    cleaned: List[str] = Field(description="Nodes whose sessions were cleaned")
    kept: List[str] = Field(description="Nodes whose sessions were preserved")
    busy: List[str] = Field(
        default_factory=list,
        description="Nodes preserved because a command/configuration job was still running",
    )


# ============================================================================
# Error Models
# ============================================================================

class SSHConnectionError(BaseModel):
    """Detailed SSH connection error information"""
    error_type: Literal[
        "authentication_failed",
        "connection_refused",
        "timeout",
        "host_unreachable",
        "unknown"
    ]
    error: str = Field(description="Error message")
    details: Optional[str] = Field(
        default=None,
        description="Additional error details"
    )
    suggestion: str = Field(description="Suggested fix for the error")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "error_type": "authentication_failed",
                    "error": "Authentication failed",
                    "details": "The connection was rejected by the SSH endpoint.",
                    "suggestion": "Verify that the authorized guest account was provisioned out of band. Do not pass or store guest credentials in MCP prompts, console commands, or project documentation; this service has no protected guest-secret input."
                },
                {
                    "error_type": "connection_refused",
                    "error": "Connection refused",
                    "details": "The SSH endpoint refused the connection.",
                    "suggestion": "SSH server may not be running. Use console tools to enable SSH: send_console('R1', 'ip ssh version 2')"
                },
                {
                    "error_type": "timeout",
                    "error": "Connection timeout",
                    "details": "The SSH connection deadline expired.",
                    "suggestion": "Check network connectivity. Verify IP address is correct and device is reachable."
                }
            ]
        }
    }


class ErrorResponse(BaseModel):
    """Generic error response"""
    error: str
    details: Optional[str] = None
    ssh_connection_error: Optional[SSHConnectionError] = None


# ============================================================================
# Typed proxy diagnostics
# ============================================================================

class ProxyPingRequest(BaseModel):
    """Bounded ICMP diagnostic using a literal IP address only."""
    model_config = ConfigDict(extra="forbid", strict=True)

    target: str = Field(
        ..., min_length=2, max_length=45, description="Literal IPv4 or IPv6 address"
    )
    count: int = Field(default=2, ge=1, le=5, description="Number of ICMP echo requests")
    timeout_seconds: int = Field(default=1, ge=1, le=5, description="Per-packet timeout in seconds")


class ProxyPingResponse(BaseModel):
    """Result of a bounded proxy ping."""
    success: bool = Field(description="Whether at least one ICMP echo reply was received")
    target: str = Field(description="Validated literal IP address")
    count: int = Field(description="Number of ICMP echo requests")
    timeout_seconds: int = Field(description="Per-packet timeout in seconds")
    output: str = Field(default="", description="Ping output, capped by the API")
    execution_time: float = Field(description="Execution time in seconds")
    error: Optional[str] = Field(default=None, description="Bounded diagnostic error, if any")


# ============================================================================
# TFTP Management (v0.3.0)
# ============================================================================

class TFTPRequest(BaseModel):
    """Small control request for TFTP inventory, deletion, or status."""
    action: str = Field(..., description="Action: list, delete, status")
    filename: Optional[str] = Field(default=None, max_length=128, description="Safe filename for delete")


class TFTPFile(BaseModel):
    """TFTP file information"""
    filename: str
    size: int
    modified: str
    is_dir: bool = False


class TFTPResponse(BaseModel):
    """Response from TFTP operations"""
    success: bool
    action: str
    files: Optional[List[TFTPFile]] = None
    message: Optional[str] = None
    error: Optional[str] = None
    file_count: Optional[int] = None
    total_bytes: Optional[int] = None
    max_file_bytes: Optional[int] = None
    max_total_bytes: Optional[int] = None
    max_files: Optional[int] = None
    udp_enabled: Optional[bool] = None


# ============================================================================
# HTTP Client (v0.3.0)
# ============================================================================

class HTTPClientRequest(BaseModel):
    """Request for HTTP client operations"""
    model_config = ConfigDict(extra="forbid")

    action: Literal["get", "status"] = Field(..., description="Action: get, status")
    url: str = Field(..., description="HTTP(S) URL to an allowed literal IP address")
    timeout: int = Field(default=10, ge=1, le=120, description="Request timeout in seconds")
    verify_ssl: bool = Field(default=True, description="Verify SSL certificates")
    headers: Optional[Dict[str, str]] = Field(default=None, description="Custom HTTP headers")


class HTTPClientResponse(BaseModel):
    """Response from HTTP client operations"""
    success: bool
    action: str
    status_code: Optional[int] = None
    content: Optional[str] = None
    headers: Optional[dict] = None
    response_bytes: Optional[int] = None
    reachable: Optional[bool] = None  # For status action
    error: Optional[str] = None


# ============================================================================
# Internal Session State
# ============================================================================

class SessionInfo(BaseModel):
    """Internal session state (not exposed in API)"""
    session_id: str
    node_name: str
    project_id: Optional[str] = None
    device_type: str
    host: str
    created_at: datetime
    last_activity: datetime = Field(
        description="Last activity timestamp - updated on every operation"
    )
    session_timeout: int = Field(
        default=14400,
        description="Session timeout in seconds (default: 4 hours)"
    )
    buffer: str = ""
    buffer_size_bytes: int = 0
    buffer_retention_truncated: bool = False
    buffer_read_pos: int = 0
    jobs: List[Job] = Field(default_factory=list)
    job_output_bytes: int = 0
    sequence_counter: int = 0

    model_config = {"arbitrary_types_allowed": True}


# ============================================================================
# Traffic Widget Models (v0.4.0)
# ============================================================================

class TrafficStats(BaseModel):
    """Traffic statistics for a bridge interface"""
    rx_bytes: int = Field(default=0, description="Total bytes received")
    tx_bytes: int = Field(default=0, description="Total bytes transmitted")
    rx_packets: int = Field(default=0, description="Total packets received")
    tx_packets: int = Field(default=0, description="Total packets transmitted")
    rx_errors: int = Field(default=0, description="Receive errors")
    tx_errors: int = Field(default=0, description="Transmit errors")
    timestamp: datetime = Field(
        default_factory=datetime.utcnow,
        description="When stats were collected (UTC)"
    )


class TrafficDelta(BaseModel):
    """Traffic rate calculated from delta between two measurements"""
    rx_bps: float = Field(default=0.0, description="Receive rate (bytes/sec)")
    tx_bps: float = Field(default=0.0, description="Transmit rate (bytes/sec)")
    rx_pps: float = Field(default=0.0, description="Receive rate (packets/sec)")
    tx_pps: float = Field(default=0.0, description="Transmit rate (packets/sec)")
    interval_seconds: float = Field(default=15.0, description="Measurement interval")


class WidgetInfo(BaseModel):
    """Traffic widget state and metadata"""
    ownership_version: int = Field(
        default=0,
        description="Authenticated drawing ownership marker version; zero is legacy/unverified"
    )
    widget_id: str = Field(..., description="Unique widget identifier (UUID)")
    link_id: str = Field(..., description="GNS3 link ID this widget monitors")
    drawing_id: str = Field(..., description="GNS3 drawing ID for the widget")
    bridge_name: str = Field(..., description="ubridge bridge name (e.g. QEMU-xxx-0)")
    ubridge_port: int = Field(default=0, description="ubridge TCP hypervisor port")
    proxy_id: str = Field(..., description="Proxy instance ID for ownership")
    project_id: str = Field(..., description="GNS3 project ID")
    x: int = Field(..., description="Widget X position in topology")
    y: int = Field(..., description="Widget Y position in topology")
    # v0.5.10: Direction angle for arrow rotation
    angle: float = Field(
        default=0.0,
        description="Direction angle in degrees (0=right, 90=down) from node1 to node2"
    )
    # v0.4.2: New visualization parameters
    inverse: bool = Field(
        default=False,
        description="Swap TX/RX direction (show traffic from second node's perspective)"
    )
    chart_type: str = Field(
        default="bar",
        description="Chart type: 'bar' (vertical bars) or 'timeseries' (area graph)"
    )
    history: List[TrafficDelta] = Field(
        default=[],
        description="Historical traffic deltas for time-series chart (circular buffer)"
    )
    max_history: int = Field(
        default=30,
        description="Max history points (30 × 15s = 7.5 min)"
    )
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        description="When widget was created (UTC)"
    )
    last_update: datetime = Field(
        default_factory=datetime.utcnow,
        description="Last successful SVG update (UTC)"
    )
    last_stats: Optional[TrafficStats] = Field(
        default=None,
        description="Last collected traffic statistics"
    )
    last_delta: Optional[TrafficDelta] = Field(
        default=None,
        description="Last calculated traffic rate"
    )


class WidgetPublicInfo(BaseModel):
    """Widget fields needed by clients without exposing host internals."""
    widget_id: str
    link_id: str
    project_id: str
    x: int
    y: int
    angle: float
    inverse: bool
    chart_type: str
    created_at: datetime
    last_update: datetime


class WidgetRequest(BaseModel):
    """Request to create/manage traffic widgets"""
    action: Literal["create", "update", "delete", "list", "refresh"] = Field(
        ...,
        description="Action: create, update, delete, list, or refresh"
    )
    link_id: Optional[str] = Field(
        default=None,
        description="GNS3 link ID (required for create)"
    )
    project_id: Optional[str] = Field(
        default=None,
        description="GNS3 project ID (required for create)"
    )
    widget_id: Optional[str] = Field(
        default=None,
        description="Widget ID (required for update/delete)"
    )
    x: Optional[int] = Field(
        default=None,
        description="Override X position (optional for create/update)"
    )
    y: Optional[int] = Field(
        default=None,
        description="Override Y position (optional for create/update)"
    )
    # v0.4.2: New visualization parameters (Optional for update action, defaults for create)
    inverse: Optional[bool] = Field(
        default=None,
        description="Swap TX/RX direction (show traffic from second node's perspective). Default: False for create"
    )
    chart_type: Optional[str] = Field(
        default=None,
        description="Chart type: 'bar' (vertical bars) or 'timeseries' (area graph). Default: 'bar' for create"
    )


class WidgetResponse(BaseModel):
    """Response from widget operations"""
    success: bool = Field(..., description="Whether operation succeeded")
    action: str = Field(..., description="Action that was performed")
    widget: Optional[WidgetPublicInfo] = Field(
        default=None,
        description="Widget info (for create/delete single)"
    )
    widgets: Optional[List[WidgetPublicInfo]] = Field(
        default=None,
        description="List of widgets (for list action)"
    )
    message: Optional[str] = Field(
        default=None,
        description="Human-readable result message"
    )
    warning: Optional[str] = Field(
        default=None,
        description="Non-sensitive warning about persistence or partial outcomes"
    )
    error: Optional[str] = Field(
        default=None,
        description="Error message if failed"
    )


class BridgeInfo(BaseModel):
    """Public bridge information scoped to nodes in allowed projects."""
    name: str = Field(..., description="Bridge name (e.g. QEMU-xxx-0)")
    node_id: Optional[str] = Field(
        default=None,
        description="GNS3 node ID extracted from bridge name"
    )
    adapter: Optional[int] = Field(
        default=None,
        description="Adapter number extracted from bridge name"
    )
    link_id: Optional[str] = Field(
        default=None,
        description="Associated GNS3 link ID (if discoverable)"
    )
    stats: TrafficStats = Field(..., description="Current traffic statistics")
    has_widget: bool = Field(
        default=False,
        description="Whether a widget exists for this bridge"
    )


class TopologyInfo(BaseModel):
    """Project topology for web UI"""
    project_id: str = Field(..., description="GNS3 project ID")
    project_name: str = Field(..., description="GNS3 project name")
    nodes: List[Dict[str, Any]] = Field(
        default=[],
        description="List of nodes with positions"
    )
    links: List[Dict[str, Any]] = Field(
        default=[],
        description="List of links with endpoints"
    )
    widgets: List[WidgetPublicInfo] = Field(
        default=[],
        description="Active traffic widgets"
    )
