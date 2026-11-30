"""Input models for batch tools.

Console, SSH, and link operation models are used at the MCP boundary. Drawing models
remain documentation until their backlog item wires them to the live tool.
"""

from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
)

MAX_CONSOLE_BATCH_OPERATIONS = 32
MAX_CONSOLE_BATCH_TEXT_BYTES = 256 * 1024
MAX_CONSOLE_COMMAND_BYTES = 16 * 1024
MAX_CONSOLE_PATTERN_CHARS = 256
MAX_CONSOLE_BATCH_WAIT_SECONDS = 300
ConsolePattern = Annotated[str, Field(max_length=MAX_CONSOLE_PATTERN_CHARS)]

MAX_SSH_BATCH_OPERATIONS = 32
MAX_SSH_BATCH_TEXT_BYTES = 256 * 1024
MAX_SSH_NODE_NAME_CHARS = 128
MAX_SSH_COMMAND_BYTES = 16 * 1024
MAX_SSH_CONFIG_COMMANDS = 128
MAX_SSH_CONFIG_LINE_BYTES = 4096
MAX_SSH_CONFIG_TOTAL_BYTES = 64 * 1024
MAX_SSH_PATTERN_CHARS = 256
MAX_SSH_BATCH_OUTPUT_BYTES = 512 * 1024
MAX_SSH_BATCH_DURATION_SECONDS = 300
MAX_LINK_BATCH_OPERATIONS = 64


class _ConsoleOperationModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, hide_input_in_errors=True
    )

# ============================================================================
# Console Batch Operations
# ============================================================================


class ConsoleSendOp(_ConsoleOperationModel):
    """Send data to console"""

    type: Literal["send"]
    node_name: str
    data: str = Field(max_length=MAX_CONSOLE_COMMAND_BYTES)
    raw: bool = False

    @field_validator("data")
    @classmethod
    def validate_data_bytes(cls, value: str) -> str:
        if len(value.encode("utf-8")) > MAX_CONSOLE_COMMAND_BYTES:
            raise ValueError("data exceeds the console operation byte limit")
        return value


class ConsoleSendAndWaitOp(_ConsoleOperationModel):
    """Send command and wait for prompt"""

    type: Literal["send_and_wait"]
    node_name: str
    command: str | None = Field(default=None, max_length=MAX_CONSOLE_COMMAND_BYTES)
    wait_pattern: ConsolePattern | None = None
    timeout: int = Field(default=30, ge=0, le=300)
    raw: bool = False
    handle_pagination: bool = False
    pagination_patterns: list[ConsolePattern] | None = Field(default=None, max_length=8)
    pagination_key: str = Field(default=" ", max_length=16)

    @field_validator("command")
    @classmethod
    def validate_command_bytes(cls, value: str | None) -> str | None:
        if value is not None and len(value.encode("utf-8")) > MAX_CONSOLE_COMMAND_BYTES:
            raise ValueError("command exceeds the console operation byte limit")
        return value

class ConsoleReadOp(_ConsoleOperationModel):
    """Read console output"""

    type: Literal["read"]
    node_name: str
    mode: Literal["diff", "last_page", "num_pages", "all"] = "diff"
    pages: int = Field(default=1, ge=1, le=100)
    pattern: ConsolePattern | None = None
    case_insensitive: bool = False
    invert: bool = False
    before: int = Field(default=0, ge=0, le=100)
    after: int = Field(default=0, ge=0, le=100)
    context: int = Field(default=0, ge=0, le=100)

class ConsoleKeystrokeOp(_ConsoleOperationModel):
    """Send special keystroke"""

    type: Literal["keystroke"]
    node_name: str
    key: Literal[
        "up",
        "down",
        "right",
        "left",
        "home",
        "end",
        "pageup",
        "pagedown",
        "enter",
        "backspace",
        "delete",
        "tab",
        "esc",
        "space",
        "ctrl_c",
        "ctrl_d",
        "ctrl_z",
        "ctrl_a",
        "ctrl_e",
        "f1",
        "f2",
        "f3",
        "f4",
        "f5",
        "f6",
        "f7",
        "f8",
        "f9",
        "f10",
        "f11",
        "f12",
    ]


# Union type for all console operations
ConsoleOperation = Annotated[
    Union[ConsoleSendOp, ConsoleSendAndWaitOp, ConsoleReadOp, ConsoleKeystrokeOp],
    Field(discriminator="type"),
]

_CONSOLE_OPERATION_ADAPTER = TypeAdapter(ConsoleOperation)


def _console_text_bytes(value: object) -> int:
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, dict):
        return sum(
            len(key.encode("utf-8")) + _console_text_bytes(item)
            for key, item in value.items()
            if isinstance(key, str)
        )
    if isinstance(value, list):
        return sum(_console_text_bytes(item) for item in value)
    return 0


def normalize_console_operations(operations: list[object]) -> list[dict[str, object]]:
    """Validate a full console batch and return parser-compatible dictionaries."""
    if not isinstance(operations, list):
        raise ValueError("operations must be a list")
    if len(operations) > MAX_CONSOLE_BATCH_OPERATIONS:
        raise ValueError("console batch exceeds the 32 operation limit")

    normalized: list[dict[str, object]] = []
    for operation in operations:
        try:
            parsed = (
                operation
                if isinstance(operation, _ConsoleOperationModel)
                else _CONSOLE_OPERATION_ADAPTER.validate_python(operation, strict=True)
            )
        except ValidationError:
            raise ValueError("a console operation does not match its supported schema") from None
        payload = parsed.model_dump(exclude_unset=True)
        normalized.append(payload)

    if sum(_console_text_bytes(operation) for operation in normalized) > MAX_CONSOLE_BATCH_TEXT_BYTES:
        raise ValueError("console batch exceeds the 256 KiB text limit")
    wait_seconds = sum(
        operation.get("timeout", 30)
        for operation in normalized
        if operation.get("type") == "send_and_wait"
    )
    if wait_seconds > MAX_CONSOLE_BATCH_WAIT_SECONDS:
        raise ValueError("console batch exceeds the 300 second wait budget")
    return normalized

# ============================================================================
# SSH Batch Operations
# ============================================================================


_SSH_NODE_NAME = Annotated[
    str,
    Field(min_length=1, max_length=MAX_SSH_NODE_NAME_CHARS),
]
_SSH_SECRET_REFERENCE = Annotated[
    str,
    Field(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$",
    ),
]
_SSH_PROXY = Annotated[str, Field(min_length=1, max_length=128)]
_SSH_READ_PATTERN = Annotated[str, Field(max_length=MAX_SSH_PATTERN_CHARS)]
_SSH_EXPECT_PATTERN = Annotated[
    str,
    Field(min_length=1, max_length=MAX_SSH_PATTERN_CHARS),
]
_SSH_JOB_ID = Annotated[
    str,
    Field(
        min_length=36,
        max_length=36,
        pattern=(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{12}$"
        ),
    ),
]
_SSH_COMMAND_TEXT = Annotated[str, Field(max_length=MAX_SSH_COMMAND_BYTES)]
_SSH_CONFIG_LINE = Annotated[str, Field(max_length=MAX_SSH_CONFIG_LINE_BYTES)]
_SSH_CONFIG_COMMANDS = Annotated[
    list[_SSH_CONFIG_LINE],
    Field(min_length=1, max_length=MAX_SSH_CONFIG_COMMANDS),
]
_SSH_COMMAND = _SSH_COMMAND_TEXT | _SSH_CONFIG_COMMANDS
_SSH_READ_TIMEOUT = Annotated[int | float, Field(ge=0.1, le=900)]


class _SSHOperationModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class SSHDeviceConfig(_SSHOperationModel):
    """Non-secret Netmiko target settings accepted by configure."""

    device_type: Annotated[
        str,
        Field(
            min_length=1,
            max_length=64,
            pattern=r"^[A-Za-z0-9_.-]+$",
        ),
    ]
    host: Annotated[str, Field(min_length=1, max_length=253)]
    username: Annotated[str, Field(min_length=1, max_length=128)]
    port: int = Field(default=22, ge=1, le=65535)


class SSHConfigureOp(_SSHOperationModel):
    """Configure a node session using server-mounted secret references."""

    type: Literal["configure"]
    node_name: _SSH_NODE_NAME
    device_dict: SSHDeviceConfig
    password_secret_ref: _SSH_SECRET_REFERENCE
    enable_secret_ref: _SSH_SECRET_REFERENCE | None = None
    persist: bool = Field(default=True, description="Deprecated compatibility flag; ignored by the proxy.")
    force: bool = Field(default=False, description="Recreate a session with different settings.")
    proxy: _SSH_PROXY = "host"
    session_timeout: int = Field(default=14400, ge=60, le=86400)


class SSHCommandOp(_SSHOperationModel):
    """Run one command or a bounded configuration command list."""

    type: Literal["command"]
    node_name: _SSH_NODE_NAME
    command: _SSH_COMMAND
    expect_string: _SSH_EXPECT_PATTERN | None = None
    read_timeout: _SSH_READ_TIMEOUT = 30.0
    wait_timeout: int = Field(default=30, ge=0, le=120)


class SSHReadOp(_SSHOperationModel):
    """Read a bounded SSH session buffer."""

    type: Literal["read"]
    node_name: _SSH_NODE_NAME
    mode: Literal["diff", "last_page", "num_pages", "all"] = "diff"
    pages: int = Field(default=1, ge=1, le=100)
    pattern: _SSH_READ_PATTERN | None = None
    case_insensitive: bool = False
    invert: bool = False
    before: int = Field(default=0, ge=0, le=100)
    after: int = Field(default=0, ge=0, le=100)
    context: int = Field(default=0, ge=0, le=100)
    proxy: _SSH_PROXY | None = None


class SSHJobStatusOp(_SSHOperationModel):
    """Inspect one canonical job UUID; output is opt-in."""

    type: Literal["job_status"]
    node_name: _SSH_NODE_NAME
    job_id: _SSH_JOB_ID
    include_output: bool = False


class SSHJobWaitOp(_SSHOperationModel):
    """Wait for one canonical job UUID without returning its output."""

    type: Literal["job_wait"]
    node_name: _SSH_NODE_NAME
    job_id: _SSH_JOB_ID
    wait_timeout: int = Field(default=30, ge=0, le=120)


class SSHDisconnectOp(_SSHOperationModel):
    """Disconnect one configured node session."""

    type: Literal["disconnect"]
    node_name: _SSH_NODE_NAME


SSHOperation = Annotated[
    Union[
        SSHConfigureOp,
        SSHCommandOp,
        SSHReadOp,
        SSHJobStatusOp,
        SSHJobWaitOp,
        SSHDisconnectOp,
    ],
    Field(discriminator="type"),
]

_SSH_OPERATION_ADAPTER = TypeAdapter(SSHOperation)


def normalize_ssh_operations(operations: list[object]) -> list[dict[str, object]]:
    """Validate SSH action shapes and preserve parser defaults/explicit nulls."""
    if not isinstance(operations, list):
        raise ValueError("operations must be a list")
    if len(operations) > MAX_SSH_BATCH_OPERATIONS:
        raise ValueError("SSH batch exceeds the 32 operation limit")

    normalized: list[dict[str, object]] = []
    for operation in operations:
        try:
            parsed = (
                operation
                if isinstance(operation, _SSHOperationModel)
                else _SSH_OPERATION_ADAPTER.validate_python(operation, strict=True)
            )
        except ValidationError:
            raise ValueError("an SSH operation does not match its supported schema") from None
        normalized.append(parsed.model_dump(exclude_unset=True))
    return normalized


class _LinkOperationModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class LinkConnectOperation(_LinkOperationModel):
    """One strict connection request."""

    action: Literal["connect"]
    node_a: StrictStr
    node_b: StrictStr
    port_a: StrictInt = Field(ge=0)
    port_b: StrictInt = Field(ge=0)
    adapter_a: StrictInt | StrictStr = 0
    adapter_b: StrictInt | StrictStr = 0


class LinkDisconnectOperation(_LinkOperationModel):
    """One strict link removal request."""

    action: Literal["disconnect"]
    link_id: StrictStr


LinkOperation = Annotated[
    Union[LinkConnectOperation, LinkDisconnectOperation],
    Field(discriminator="action"),
]

_LINK_OPERATION_ADAPTER = TypeAdapter(LinkOperation)


def normalize_link_operations(operations: list[object]) -> list[dict[str, object]]:
    """Validate a link batch and preserve parser defaults in normalized dictionaries."""
    if not isinstance(operations, list):
        raise ValueError("connections must be a list")
    if not operations:
        raise ValueError("connections must contain at least one operation")
    if len(operations) > MAX_LINK_BATCH_OPERATIONS:
        raise ValueError("link batch exceeds the 64 operation limit")

    normalized: list[dict[str, object]] = []
    for operation in operations:
        candidate = operation
        if isinstance(operation, dict):
            action = operation.get("action")
            if isinstance(action, str):
                candidate = {**operation, "action": action.lower()}
        try:
            parsed = (
                candidate
                if isinstance(candidate, _LinkOperationModel)
                else _LINK_OPERATION_ADAPTER.validate_python(candidate, strict=True)
            )
        except ValidationError:
            raise ValueError("a link operation does not match its supported schema") from None
        normalized.append(parsed.model_dump(exclude_unset=True))
    return normalized


# ============================================================================
# Network Connection Operations
# ============================================================================


class ConnectionDef(BaseModel):
    """Network connection definition"""

    action: Literal["create", "delete"]
    node_a: str
    port_a: int
    node_b: str
    port_b: int


# ============================================================================
# Drawing Batch Operations
# ============================================================================


class DrawingDef(BaseModel):
    """Drawing object definition"""

    svg: str
    x: int
    y: int
    z: int = 1
    rotation: int = 0
