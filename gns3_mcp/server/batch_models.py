"""Input models for batch tools.

Console operation models are used at the MCP boundary. SSH/link/drawing models
remain legacy documentation until their backlog items wire them to live tools.
"""

from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator

MAX_CONSOLE_BATCH_OPERATIONS = 32
MAX_CONSOLE_BATCH_TEXT_BYTES = 256 * 1024
MAX_CONSOLE_COMMAND_BYTES = 16 * 1024
MAX_CONSOLE_PATTERN_CHARS = 256
MAX_CONSOLE_BATCH_WAIT_SECONDS = 300
ConsolePattern = Annotated[str, Field(max_length=MAX_CONSOLE_PATTERN_CHARS)]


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


class SSHCommandOp(BaseModel):
    """SSH command operation"""

    operation: Literal["command"] = "command"
    node_name: str
    command: str | list[str]
    expect_string: str | None = None
    read_timeout: float = 30.0
    wait_timeout: int = 30


class SSHDisconnectOp(BaseModel):
    """SSH disconnect operation"""

    operation: Literal["disconnect"] = "disconnect"
    node_name: str


# Union type for all SSH operations
SSHOperation = SSHCommandOp | SSHDisconnectOp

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
