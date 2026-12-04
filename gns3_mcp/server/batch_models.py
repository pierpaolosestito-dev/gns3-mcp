"""Input models for batch tools.

Console, SSH, link, and drawing batch models are used at the MCP boundary.
"""

from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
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
MAX_DRAWING_BATCH_OPERATIONS = 64
MAX_DRAWING_TEXT_CHARS = 8192
MAX_TEMPLATE_PORTS = 64
MAX_DOCKER_EXTRA_CONFIGS = 100
MAX_DOCKER_EXTRA_CONFIG_BYTES = 1024 * 1024
MAX_DOCKER_CUSTOM_ADAPTERS = 100
MAX_DOCKER_ADAPTER_NUMBER = 99
MAX_DOCKER_PATH_CHARS = 2048
MAX_CUSTOM_ADAPTER_TEXT_CHARS = 128
MAX_VIRTUALBOX_CUSTOM_ADAPTERS = 36
MAX_VMWARE_CUSTOM_ADAPTERS = 10
COLON_MAC_ADDRESS_PATTERN = r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$"
_DRAWING_COLOR_PATTERN = r"^(?:#[0-9A-Fa-f]{3,4}|#[0-9A-Fa-f]{6}|#[0-9A-Fa-f]{8}|[A-Za-z]{1,32})$"
_DRAWING_FONT_PATTERN = r"^[A-Za-z0-9 _,-]{1,64}$"
_DrawingColor = Annotated[StrictStr, Field(pattern=_DRAWING_COLOR_PATTERN)]
_DrawingFont = Annotated[StrictStr, Field(pattern=_DRAWING_FONT_PATTERN)]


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
    port_a: Annotated[StrictInt, Field(ge=0)] | Literal["auto"]
    port_b: Annotated[StrictInt, Field(ge=0)] | Literal["auto"]
    adapter_a: StrictInt | StrictStr = 0
    adapter_b: StrictInt | StrictStr = 0

    @model_validator(mode="after")
    def validate_auto_port_adapter(self):
        if self.port_a == "auto" and "adapter_a" in self.model_fields_set:
            raise ValueError("adapter_a must be omitted when port_a is auto")
        if self.port_b == "auto" and "adapter_b" in self.model_fields_set:
            raise ValueError("adapter_b must be omitted when port_b is auto")
        return self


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


class _DrawingCreateModel(BaseModel):
    """Shared drawing fields; fields from other shapes may be present only as null."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    x: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    y: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    z: StrictInt = Field(default=0, ge=-100_000, le=100_000)
    width: None = None
    height: None = None
    rx: None = None
    ry: None = None
    fill_color: None = None
    border_color: None = None
    border_width: None = None
    x2: None = None
    y2: None = None
    text: None = None
    font_size: None = None
    font_weight: None = None
    font_family: None = None
    color: None = None


class DrawingRectangle(_DrawingCreateModel):
    drawing_type: Literal["rectangle"]
    width: StrictInt = Field(ge=1, le=100_000)
    height: StrictInt = Field(ge=1, le=100_000)
    fill_color: _DrawingColor = "#ffffff"
    border_color: _DrawingColor = "#000000"
    border_width: StrictInt = Field(default=2, ge=0, le=1000)


class DrawingEllipse(_DrawingCreateModel):
    drawing_type: Literal["ellipse"]
    rx: StrictInt = Field(ge=1, le=50_000)
    ry: StrictInt = Field(ge=1, le=50_000)
    fill_color: _DrawingColor = "#ffffff"
    border_color: _DrawingColor = "#000000"
    border_width: StrictInt = Field(default=2, ge=0, le=1000)


class DrawingLine(_DrawingCreateModel):
    drawing_type: Literal["line"]
    x2: StrictInt = Field(ge=-100_000, le=100_000)
    y2: StrictInt = Field(ge=-100_000, le=100_000)
    color: _DrawingColor = "#000000"
    border_width: StrictInt = Field(default=2, ge=1, le=1000)


class DrawingText(_DrawingCreateModel):
    drawing_type: Literal["text"]
    text: StrictStr = Field(min_length=1, max_length=MAX_DRAWING_TEXT_CHARS)
    font_size: StrictInt = Field(default=10, ge=1, le=1000)
    font_weight: Literal["normal", "bold"] = "normal"
    font_family: _DrawingFont = "TypeWriter"
    color: _DrawingColor = "#000000"


def _normalize_drawing_type(value: object) -> object:
    if isinstance(value, dict):
        drawing_type = value.get("drawing_type")
        if isinstance(drawing_type, str):
            return {**value, "drawing_type": drawing_type.lower()}
    return value


_DrawingCreateUnion = Annotated[
    Union[DrawingRectangle, DrawingEllipse, DrawingLine, DrawingText],
    Field(discriminator="drawing_type"),
]
DrawingOperation = Annotated[
    _DrawingCreateUnion,
    BeforeValidator(_normalize_drawing_type),
]
_DRAWING_OPERATION_ADAPTER = TypeAdapter(DrawingOperation)


def normalize_drawing_operations(drawings: list[object]) -> list[dict[str, object]]:
    """Validate a drawing create batch and preserve builder defaults/nullable cross-fields."""
    if not isinstance(drawings, list):
        raise ValueError("drawings must be a list")
    if not drawings:
        raise ValueError("drawings must contain at least one definition")
    if len(drawings) > MAX_DRAWING_BATCH_OPERATIONS:
        raise ValueError("drawing batch exceeds the 64 drawing limit")

    normalized: list[dict[str, object]] = []
    for drawing in drawings:
        candidate = _normalize_drawing_type(drawing)
        try:
            parsed = (
                candidate
                if isinstance(candidate, _DrawingCreateModel)
                else _DRAWING_OPERATION_ADAPTER.validate_python(candidate, strict=True)
            )
        except ValidationError:
            raise ValueError("a drawing definition does not match its supported schema") from None
        normalized.append(parsed.model_dump(exclude_unset=True))
    return normalized


class _TemplatePortModel(BaseModel):
    """Strict base for custom template port mappings."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    port_number: StrictInt = Field(ge=0, le=MAX_TEMPLATE_PORTS - 1)
    name: StrictStr = Field(min_length=1, max_length=64)


class EthernetHubPort(_TemplatePortModel):
    """One Ethernet hub port mapping."""


class EthernetSwitchPort(_TemplatePortModel):
    """One Ethernet switch port mapping."""

    type: Literal["access", "dot1q", "qinq"]
    vlan: StrictInt = Field(ge=1, le=4094)
    ethertype: Literal["0x8100", "0x88A8", "0x9100", "0x9200"] = "0x8100"


class CloudEthernetPort(_TemplatePortModel):
    """One Cloud mapping to a host Ethernet interface."""

    type: Literal["ethernet"]
    interface: StrictStr = Field(min_length=1, max_length=255)


class CloudTapPort(_TemplatePortModel):
    """One Cloud mapping to a TAP interface and optional bridge."""

    type: Literal["tap"]
    interface: StrictStr = Field(min_length=1, max_length=255)
    bridge: StrictStr | None = Field(default=None, min_length=1, max_length=15)


class CloudUdpPort(_TemplatePortModel):
    """One Cloud UDP tunnel mapping."""

    type: Literal["udp"]
    lport: StrictInt = Field(ge=1, le=65535)
    rhost: StrictStr = Field(min_length=1, max_length=253)
    rport: StrictInt = Field(ge=1, le=65535)


CloudPort = Annotated[
    Union[CloudEthernetPort, CloudTapPort, CloudUdpPort],
    Field(discriminator="type"),
]

_HUB_PORT_ADAPTER = TypeAdapter(EthernetHubPort)
_SWITCH_PORT_ADAPTER = TypeAdapter(EthernetSwitchPort)
_CLOUD_PORT_ADAPTER = TypeAdapter(CloudPort)


def _normalize_template_ports(
    ports: list[object],
    *,
    adapter: TypeAdapter,
    expected_models: tuple[type[BaseModel], ...],
    kind: str,
) -> list[dict[str, object]]:
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_TEMPLATE_PORTS:
        raise ValueError(f"{kind} ports_mapping must contain between 1 and {MAX_TEMPLATE_PORTS} ports")

    normalized: list[dict[str, object]] = []
    for port in ports:
        try:
            parsed = port if isinstance(port, expected_models) else adapter.validate_python(port, strict=True)
        except ValidationError:
            raise ValueError(f"a {kind} port does not match its supported schema") from None
        normalized.append(parsed.model_dump(mode="json", exclude_unset=True))
    return normalized


def normalize_ethernet_hub_ports(ports: list[object]) -> list[dict[str, object]]:
    """Validate hub port field shapes while leaving cross-port checks to the template validator."""
    return _normalize_template_ports(
        ports,
        adapter=_HUB_PORT_ADAPTER,
        expected_models=(EthernetHubPort,),
        kind="Ethernet hub",
    )


def normalize_ethernet_switch_ports(ports: list[object]) -> list[dict[str, object]]:
    """Validate switch port field shapes while leaving cross-port checks to the template validator."""
    return _normalize_template_ports(
        ports,
        adapter=_SWITCH_PORT_ADAPTER,
        expected_models=(EthernetSwitchPort,),
        kind="Ethernet switch",
    )


def normalize_cloud_ports(ports: list[object]) -> list[dict[str, object]]:
    """Validate Cloud port variants while leaving environment checks to the template validator."""
    return _normalize_template_ports(
        ports,
        adapter=_CLOUD_PORT_ADAPTER,
        expected_models=(CloudEthernetPort, CloudTapPort, CloudUdpPort),
        kind="Cloud",
    )


_DYNAMIPS_SLOT_MODULES = Literal[
    "",
    "C7200-IO-2FE",
    "C7200-IO-FE",
    "C7200-IO-GE-E",
    "NM-16ESW",
    "NM-1E",
    "NM-1FE-TX",
    "NM-4E",
    "NM-4T",
    "PA-2FE-TX",
    "PA-4E",
    "PA-4T+",
    "PA-8E",
    "PA-8T",
    "PA-A1",
    "PA-FE-TX",
    "PA-GE",
    "PA-POS-OC3",
    "C2600-MB-2FE",
    "C2600-MB-1E",
    "C1700-MB-1FE",
    "C2600-MB-2E",
    "C2600-MB-1FE",
    "C1700-MB-WIC1",
    "GT96100-FE",
    "Leopard-2FE",
]
_DYNAMIPS_WIC_TYPES = Literal["", "WIC-1ENET", "WIC-1T", "WIC-2T"]


class _DynamipsMappingModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class DynamipsSlotModules(_DynamipsMappingModel):
    """Bounded mapping of Dynamips slot names to supported module names."""

    slot0: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)
    slot1: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)
    slot2: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)
    slot3: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)
    slot4: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)
    slot5: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)
    slot6: _DYNAMIPS_SLOT_MODULES = Field(default_factory=lambda: None)


class DynamipsWics(_DynamipsMappingModel):
    """Bounded mapping of Dynamips WIC slot names to supported WIC types."""

    wic0: _DYNAMIPS_WIC_TYPES = Field(default_factory=lambda: None)
    wic1: _DYNAMIPS_WIC_TYPES = Field(default_factory=lambda: None)
    wic2: _DYNAMIPS_WIC_TYPES = Field(default_factory=lambda: None)


_DYNAMIPS_SLOT_MODULES_ADAPTER = TypeAdapter(DynamipsSlotModules)
_DYNAMIPS_WICS_ADAPTER = TypeAdapter(DynamipsWics)


def _normalize_dynamips_mapping(
    value: object,
    *,
    adapter: TypeAdapter,
    model_type: type[BaseModel],
    field_name: str,
) -> dict[str, object] | None:
    if value is None:
        return None
    try:
        parsed = value if isinstance(value, model_type) else adapter.validate_python(value, strict=True)
    except ValidationError:
        raise ValueError(f"{field_name} does not match the supported Dynamips mapping schema") from None
    return parsed.model_dump(mode="json", exclude_unset=True)


def normalize_dynamips_slot_modules(value: object) -> dict[str, object] | None:
    """Validate slot/module names while preserving omitted slots and empty mappings."""
    return _normalize_dynamips_mapping(
        value,
        adapter=_DYNAMIPS_SLOT_MODULES_ADAPTER,
        model_type=DynamipsSlotModules,
        field_name="slot_modules",
    )


def normalize_dynamips_wics(value: object) -> dict[str, object] | None:
    """Validate WIC slot names while preserving omitted slots and empty mappings."""
    return _normalize_dynamips_mapping(
        value,
        adapter=_DYNAMIPS_WICS_ADAPTER,
        model_type=DynamipsWics,
        field_name="wics",
    )


class _DockerNestedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class _CustomAdapterModel(_DockerNestedModel):
    """Shared strict custom-adapter fields across template types."""

    adapter_number: StrictInt = Field(ge=0)
    port_name: StrictStr | None = Field(default=None, max_length=MAX_CUSTOM_ADAPTER_TEXT_CHARS)
    adapter_type: StrictStr | None = Field(default=None, max_length=MAX_CUSTOM_ADAPTER_TEXT_CHARS)
    mac_address: StrictStr | None = Field(default=None, pattern=COLON_MAC_ADDRESS_PATTERN)


class DockerExtraConfig(_DockerNestedModel):
    """One injected container file; the runtime validator owns path/content semantics."""

    target: StrictStr = Field(min_length=1, max_length=MAX_DOCKER_PATH_CHARS)
    content: StrictStr = Field(default="", max_length=MAX_DOCKER_EXTRA_CONFIG_BYTES)


class DockerCustomAdapter(_CustomAdapterModel):
    """One Docker custom adapter mapping."""

    adapter_number: StrictInt = Field(ge=0, le=MAX_DOCKER_ADAPTER_NUMBER)


class VirtualBoxCustomAdapter(_CustomAdapterModel):
    """One VirtualBox adapter with its platform-specific number range."""

    adapter_number: StrictInt = Field(ge=0, le=MAX_VIRTUALBOX_CUSTOM_ADAPTERS - 1)


class VMwareCustomAdapter(_CustomAdapterModel):
    """One VMware adapter with its platform-specific number range."""

    adapter_number: StrictInt = Field(ge=0, le=MAX_VMWARE_CUSTOM_ADAPTERS - 1)


_DOCKER_EXTRA_CONFIG_ADAPTER = TypeAdapter(DockerExtraConfig)
_DOCKER_CUSTOM_ADAPTER_ADAPTER = TypeAdapter(DockerCustomAdapter)
_VIRTUALBOX_CUSTOM_ADAPTER_ADAPTER = TypeAdapter(VirtualBoxCustomAdapter)
_VMWARE_CUSTOM_ADAPTER_ADAPTER = TypeAdapter(VMwareCustomAdapter)


def _normalize_docker_nested_items(
    items: object,
    *,
    adapter: TypeAdapter,
    model_type: type[BaseModel],
    maximum: int,
    field_name: str,
) -> list[dict[str, object]] | None:
    if items is None:
        return None
    if not isinstance(items, list) or len(items) > maximum:
        raise ValueError(f"{field_name} must contain at most {maximum} objects")

    normalized: list[dict[str, object]] = []
    total_content_bytes = 0
    for item in items:
        try:
            parsed = item if isinstance(item, model_type) else adapter.validate_python(item, strict=True)
        except ValidationError:
            raise ValueError(f"an item in {field_name} does not match the supported schema") from None
        if isinstance(parsed, DockerExtraConfig):
            try:
                total_content_bytes += len(parsed.content.encode("utf-8"))
            except UnicodeEncodeError:
                raise ValueError("extra_configs content is not valid UTF-8 text") from None
            if total_content_bytes > MAX_DOCKER_EXTRA_CONFIG_BYTES:
                raise ValueError("extra_configs content exceeds the UTF-8 byte limit")
        normalized.append(parsed.model_dump(mode="json", exclude_unset=True))
    return normalized


def normalize_docker_extra_configs(items: object) -> list[dict[str, object]] | None:
    """Validate bounded injected-file records and aggregate UTF-8 content size."""
    return _normalize_docker_nested_items(
        items,
        adapter=_DOCKER_EXTRA_CONFIG_ADAPTER,
        model_type=DockerExtraConfig,
        maximum=MAX_DOCKER_EXTRA_CONFIGS,
        field_name="extra_configs",
    )


def normalize_docker_custom_adapters(items: object) -> list[dict[str, object]] | None:
    """Validate bounded Docker custom-adapter records."""
    return _normalize_docker_nested_items(
        items,
        adapter=_DOCKER_CUSTOM_ADAPTER_ADAPTER,
        model_type=DockerCustomAdapter,
        maximum=MAX_DOCKER_CUSTOM_ADAPTERS,
        field_name="custom_adapters",
    )


def _normalize_vm_custom_adapters(
    items: object,
    *,
    adapter: TypeAdapter,
    model_type: type[BaseModel],
    maximum: int,
    vm_type: str,
) -> list[dict[str, object]] | None:
    if items is None:
        return None
    if not isinstance(items, list) or len(items) > maximum:
        raise ValueError(f"{vm_type} custom_adapters must contain at most {maximum} objects")
    normalized: list[dict[str, object]] = []
    for item in items:
        try:
            parsed = item if isinstance(item, model_type) else adapter.validate_python(item, strict=True)
        except ValidationError:
            raise ValueError(f"an item in {vm_type} custom_adapters does not match the supported schema") from None
        normalized.append(parsed.model_dump(mode="json", exclude_unset=True))
    return normalized


def normalize_virtualbox_custom_adapters(items: object) -> list[dict[str, object]] | None:
    """Validate VirtualBox custom adapters while preserving omitted optional fields."""
    return _normalize_vm_custom_adapters(
        items,
        adapter=_VIRTUALBOX_CUSTOM_ADAPTER_ADAPTER,
        model_type=VirtualBoxCustomAdapter,
        maximum=MAX_VIRTUALBOX_CUSTOM_ADAPTERS,
        vm_type="VirtualBox",
    )


def normalize_vmware_custom_adapters(items: object) -> list[dict[str, object]] | None:
    """Validate VMware custom adapters while preserving omitted optional fields."""
    return _normalize_vm_custom_adapters(
        items,
        adapter=_VMWARE_CUSTOM_ADAPTER_ADAPTER,
        model_type=VMwareCustomAdapter,
        maximum=MAX_VMWARE_CUSTOM_ADAPTERS,
        vm_type="VMware",
    )
