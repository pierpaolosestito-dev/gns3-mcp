"""Console management tools for GNS3 MCP Server

Provides tools for interacting with node consoles via telnet.
"""

import asyncio
import ipaddress
import json
import logging
import re
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import regex as timeout_regex

from error_utils import (
    console_connection_failed_error,
    create_error_response,
    node_not_found_error,
    node_stopped_error,
    project_not_found_error,
    redacted_exception_summary,
    validation_error,
)
from models import ConsoleStatus, ErrorCode
from mutation_policy import ensure_mutations_allowed, get_mutation_policy
from console_operation_locks import serialized_console_operation
from console_send import ConsoleSendResult
from operation_receipts import (
    reset_mutation_dispatch_enabled,
    set_mutation_dispatch_enabled,
)

if TYPE_CHECKING:
    from interfaces import IAppContext

logger = logging.getLogger(__name__)

_READONLY_IOS_INTERFACE_RE = re.compile(
    r"^(?:GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)"
    r"\d+(?:/\d+){0,2}$",
    re.IGNORECASE,
)
_READONLY_IOS_ROUTER_ID_RE = re.compile(
    r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
)
_READONLY_IOS_SHOW_TIMEOUT_SECONDS = 8
_READONLY_IOS_SHOW_MAX_BYTES = 256 * 1024
_CONSOLE_REGEX_MATCH_TIMEOUT_SECONDS = 0.05
_CONSOLE_READ_REGEX_BUDGET_SECONDS = 0.25
_CONSOLE_WAIT_REGEX_BUDGET_SECONDS = 1.0
_CONSOLE_BATCH_OUTPUT_BYTES = 512 * 1024


def _truncate_console_output(text: str, byte_limit: int) -> tuple[str, bool, int]:
    """Return a UTF-8-safe prefix, whether it was truncated, and bytes retained."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= byte_limit:
        return text, False, len(encoded)
    truncated = encoded[:byte_limit].decode("utf-8", errors="ignore")
    return truncated, True, len(truncated.encode("utf-8"))


class _RegexSearchBudget:
    """Apply a per-match timeout and a cumulative budget to console regex work."""

    def __init__(self, budget_seconds: float) -> None:
        self._remaining_seconds = budget_seconds

    def _next_timeout(self) -> float:
        if self._remaining_seconds <= 0:
            raise TimeoutError("console regex budget exceeded")
        return min(_CONSOLE_REGEX_MATCH_TIMEOUT_SECONDS, self._remaining_seconds)

    def search(self, compiled_pattern, text: str):
        timeout = self._next_timeout()
        started = time.monotonic()
        try:
            return compiled_pattern.search(text, timeout=timeout)
        finally:
            self._remaining_seconds -= time.monotonic() - started

    def sub(self, compiled_pattern, replacement: str, text: str) -> str:
        timeout = self._next_timeout()
        started = time.monotonic()
        try:
            return compiled_pattern.sub(replacement, text, timeout=timeout)
        finally:
            self._remaining_seconds -= time.monotonic() - started


def _console_pattern_timeout_response(
    send_status: str | None,
    output: str,
    wait_time: float,
    wait_only: bool,
    pagination_count: int | None = None,
) -> str:
    """Report a bounded regex timeout without exposing the caller's pattern."""
    dispatched = send_status == "sent"
    result = {
        "status": "uncertain" if dispatched else "error",
        "send_status": "uncertain" if dispatched else None,
        "error": "console_pattern_timeout",
        "output": output,
        "pattern_found": False,
        "timeout_occurred": False,
        "wait_time": wait_time,
        "wait_only": wait_only,
    }
    if pagination_count is not None:
        result["pagination_handled"] = pagination_count
    return json.dumps(result, indent=2)


async def _auto_connect_console(
    app: "IAppContext", node_name: str, allow_stale: bool = False
) -> str | None:
    """Make sure the node has a usable console session

    ConsoleManager.connect() reuses a live session, replaces a stale one when the
    node was deleted and recreated with the same name (GM-84) and reopens a closed
    connection in place, keeping buffer and read-first state (GM-108).

    Args:
        allow_stale: if reopening fails but a session with captured output exists,
            carry on with it (reads show what was captured before the console closed;
            the batch result gets a warning)

    Returns:
        JSON error message if connection fails, None if successful
    """
    if not app.current_project_id:
        return project_not_found_error()

    # Always resolve the current node to get its node_id for stale session detection
    nodes = await app.gns3.get_nodes(app.current_project_id)
    node = next((n for n in nodes if n["name"] == node_name), None)

    if not node:
        available_nodes = [n["name"] for n in nodes]
        return node_not_found_error(
            node_name=node_name, project_id=app.current_project_id, available_nodes=available_nodes
        )

    # Check console type
    console_type = node["console_type"]
    if console_type not in ["telnet"]:
        return validation_error(
            message="Console type is not supported",
            parameter="console_type",
            value=console_type,
            valid_values=["telnet"],
        )

    if not node["console"]:
        return node_stopped_error(node_name=node_name, operation="console access")

    # Parse the controller URL so IPv6 literals and optional URL components are
    # handled correctly. Never reflect userinfo from the URL in an error/result.
    try:
        host = urlsplit(app.gns3.base_url).hostname
    except (TypeError, ValueError):
        host = None
    if not host:
        return validation_error(
            message="Controller URL does not contain a valid host",
            parameter="controller_url",
            value=None,
            valid_values=["an HTTP or HTTPS URL with a hostname"],
        )
    port = node["console"]

    try:
        await app.console.connect(host, port, node_name, node_id=node.get("node_id", ""))
        return None
    except Exception as e:
        if allow_stale and app.console.has_session(node_name):
            return None
        if node.get("status") == "stopped":
            return node_stopped_error(node_name=node_name, operation="console access")
        return console_connection_failed_error(
            node_name=node_name,
            host=host,
            port=port,
            details=redacted_exception_summary(e, label="Console connection"),
        )


def _console_disconnected_error(
    app: "IAppContext", node_name: str, error: str, context: dict, details: str | None = None
) -> str:
    """CONSOLE_DISCONNECTED: the console was lost and reopening it once failed"""
    reason = app.console.last_error_by_node(node_name)
    if details is None:
        details = "Console connection was lost and reopening it failed"
    if isinstance(reason, str) and reason:
        details = f"{details}: {reason}"
    return create_error_response(
        error=error,
        error_code=ErrorCode.CONSOLE_DISCONNECTED.value,
        details=details,
        suggested_action='Check the node is started (node(action="list")), then retry; the console is reopened automatically',
        context={"node_name": node_name, **context},
    )


def _console_send_outcome_error(
    app: "IAppContext",
    node_name: str,
    action: str,
    context: dict,
    outcome: ConsoleSendResult,
    extra: dict | None = None,
) -> str:
    """Serialize a known pre-dispatch failure or ambiguous post-write outcome."""
    if outcome.status == "uncertain":
        payload = {
            "status": "uncertain",
            "send_status": "uncertain",
            "error": "console_send_uncertain",
            "details": (
                "A console write was attempted but its local drain did not complete. "
                "The guest may have received the bytes; the payload was not resent."
            ),
            "suggested_action": (
                "Read the console and reconcile guest state before sending more input."
            ),
            "context": {
                "node_name": node_name,
                "action": action,
                "send_reason": outcome.reason,
                **context,
            },
        }
    else:
        response = _console_disconnected_error(
            app,
            node_name,
            f"Failed to {action} for node '{node_name}'",
            context,
        )
        try:
            payload = json.loads(response)
        except (json.JSONDecodeError, TypeError):
            payload = {"error": response}
        if not isinstance(payload, dict):
            payload = {"error": response}
        payload["status"] = "not_sent"
        payload["send_status"] = "not_sent"
        payload["send_reason"] = outcome.reason

    if extra:
        payload.update(extra)
    return json.dumps(payload, indent=2)


@serialized_console_operation
async def send_console_impl(
    app: "IAppContext", node_name: str, data: str, raw: bool = False
) -> str:
    """Send data to console (auto-connects if needed)

    Sends data immediately to console without waiting for response.
    For interactive workflows, use read_console() after sending to verify output.

    Timing Considerations:
    - Console output appears in background buffer (read via read_console)
    - Allow 0.5-2 seconds after send before reading for command processing
    - Interactive prompts (login, password) may need 1-3 seconds to appear
    - Boot/initialization sequences may take 30-60 seconds

    Auto-connect Behavior:
    - First send/read automatically connects to console (no manual connect needed)
    - Connection persists until disconnect_console() or 30-minute timeout
    - Check connection state with query_resource("sessions://console/")

    Escape Sequence Processing:
    - By default, processes common escape sequences (\n, \r, \t, \x1b)
    - Use raw=True to send data without processing (for binary data)

    Args:
        node_name: Name of the node (e.g., "Router1")
        data: Data to send - include newline for commands (e.g., "enable\n")
              Send just "\n" to wake console and check for prompts
        raw: If True, send data without escape sequence processing (default: False)

    Returns:
        JSON describing local writer-drain status; a completed drain does not verify guest receipt

    Example - Wake console and check state:
        send_console("R1", "\n")
        await 1 second
        read_console("R1", diff=True)  # See what prompt appeared
    """
    ensure_mutations_allowed("console send to guest")

    # Auto-connect if needed
    error = await _auto_connect_console(app, node_name)
    if error:
        return error

    # Check if terminal has been accessed (read) before sending
    if not app.console.has_accessed_terminal_by_node(node_name):
        return create_error_response(
            error=f"Cannot send to console for node '{node_name}' - terminal not accessed yet",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details="You must read the console first to understand the current terminal state (prompt, login screen, etc.) before sending commands",
            suggested_action="Check the terminal state with a console 'read' operation (mode 'last_page' or 'diff'), then retry sending",
            context={"node_name": node_name, "reason": "terminal_not_accessed"},
        )

    # Process escape sequences unless raw mode
    if not raw:
        # First handle escape sequences (backslash-escaped strings)
        data = data.replace("\\r\\n", "\r\n")  # \r\n → CR+LF
        data = data.replace("\\n", "\n")  # \n → LF
        data = data.replace("\\r", "\r")  # \r → CR
        data = data.replace("\\t", "\t")  # \t → tab
        data = data.replace("\\x1b", "\x1b")  # \x1b → ESC

        # Then normalize all newlines to LF for Unix/Linux compatibility
        # This handles copy-pasted multi-line text
        data = data.replace("\r\n", "\n")  # Normalize CRLF to LF
        data = data.replace("\r", "\n")  # Normalize CR to LF
        # Note: Don't convert to CRLF - Unix/Linux devices expect LF only
        # Windows/Cisco devices handle LF correctly via telnet protocol

    outcome = await app.console.send_by_node(node_name, data)
    if outcome.status != "sent":
        return _console_send_outcome_error(app, node_name, "send data to console", {}, outcome)
    return json.dumps(
        {
            "status": "sent",
            "send_status": "sent",
            "success": True,
            "delivery": "local_writer_drain_completed",
            "guest_acknowledged": False,
        },
        indent=2,
    )


@serialized_console_operation
async def read_console_impl(
    app: "IAppContext",
    node_name: str,
    mode: str = "diff",
    pages: int = 1,
    pattern: str | None = None,
    case_insensitive: bool = False,
    invert: bool = False,
    before: int = 0,
    after: int = 0,
    context: int = 0,
) -> str:
    """Read console output (auto-connects if needed)

    Reads accumulated output from background console buffer. Output accumulates
    while device runs - this function retrieves it without blocking.

    Buffer Behavior:
    - Background task continuously reads console into 10MB buffer
    - Diff mode (DEFAULT): Returns only NEW output since last read
    - Last page mode: Returns last ~25 lines of buffer
    - Num pages mode: Returns last N pages (~25 lines per page)
    - All mode: Returns ALL console output since connection (WARNING: May produce >25000 tokens!)
    - Read position advances with each diff mode read

    Timing Recommendations:
    - After send_console(): Wait 0.5-2s before reading for command output
    - After node start: Wait 30-60s for boot messages
    - Interactive prompts: Wait 1-3s for prompt to appear

    State Detection Tips:
    - Look for prompt patterns: "Router>", "Login:", "Password:", "#"
    - Check for "% " at start of line (IOS error messages)
    - Look for "[OK]" or "failed" for command results
    - MikroTik prompts: "[admin@RouterOS] > " or similar

    Args:
        node_name: Name of the node
        mode: Output mode (default: "diff")
            - "diff": Return only new output since last read (DEFAULT)
            - "last_page": Return last ~25 lines of buffer
            - "num_pages": Return last N pages (use 'pages' parameter)
            - "all": Return entire buffer (WARNING: Use carefully! May produce >25000 tokens.
                     Consider using mode="num_pages" with a specific number of pages instead.)
        pages: Number of pages to return (only valid with mode="num_pages", default: 1)
               Each page contains ~25 lines. ERROR if used with other modes.

    Returns:
        Console output (ANSI escape codes stripped, line endings normalized)
        or "No output available" if buffer empty

    Example - Interactive session (default):
        output = read_console("R1")  # mode="diff" by default
        if "Login:" in output:
            send_console("R1", "admin\\n")

    Example - Check recent output:
        output = read_console("R1", mode="last_page")  # Last 25 lines

    Example - Get multiple pages:
        output = read_console("R1", mode="num_pages", pages=3)  # Last 75 lines

    Example - Get everything (use carefully):
        output = read_console("R1", mode="all")  # Entire buffer - may be huge!
    """
    # Validate pages parameter is only used with num_pages mode
    if pages != 1 and mode != "num_pages":
        return create_error_response(
            error="Invalid parameter combination",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="The 'pages' parameter can only be used with mode='num_pages'.",
            suggested_action="Either change mode to 'num_pages' or remove the 'pages' parameter",
            context={"mode": mode, "pages": pages},
        )

    # Validate mode parameter
    if mode not in ("diff", "last_page", "num_pages", "all"):
        return validation_error(
            message="Invalid console buffer mode",
            parameter="mode",
            value=mode,
            valid_values=["diff", "last_page", "num_pages", "all"],
        )

    # Auto-connect if needed; a closed console that cannot be reopened still shows
    # what was captured before it closed (the batch result carries a warning)
    error = await _auto_connect_console(app, node_name, allow_stale=True)
    if error:
        return error

    if mode == "diff":
        # Return only new output since last read
        output = app.console.get_diff_by_node(node_name)
    elif mode == "last_page":
        # Return last ~25 lines
        full_output = app.console.get_output_by_node(node_name)
        if full_output:
            lines = full_output.splitlines()
            output = "\n".join(lines[-25:]) if len(lines) > 25 else full_output
        else:
            output = None
    elif mode == "num_pages":
        # Return last N pages (~25 lines per page)
        full_output = app.console.get_output_by_node(node_name)
        if full_output:
            lines = full_output.splitlines()
            lines_to_return = 25 * pages
            output = (
                "\n".join(lines[-lines_to_return:]) if len(lines) > lines_to_return else full_output
            )
        else:
            output = None
    else:  # mode == "all"
        # Return entire buffer
        output = app.console.get_output_by_node(node_name)

    # Apply grep filter if pattern provided
    if pattern and output:
        try:
            output = _grep_filter(
                output,
                pattern,
                case_insensitive=case_insensitive,
                invert=invert,
                before=before,
                after=after,
                context=context,
            )
        except timeout_regex.error:
            return json.dumps(
                {"status": "error", "error": "invalid_console_pattern", "output": ""}
            )
        except TimeoutError:
            return json.dumps(
                {"status": "error", "error": "console_pattern_timeout", "output": ""}
            )

    return output if output is not None else "No output available"


def _grep_filter(
    text: str,
    pattern: str,
    case_insensitive: bool = False,
    invert: bool = False,
    before: int = 0,
    after: int = 0,
    context: int = 0,
) -> str:
    """
    Filter text using grep-style pattern matching

    Args:
        text: Input text to filter
        pattern: Regex pattern to match
        case_insensitive: Ignore case when matching (grep -i)
        invert: Return non-matching lines (grep -v)
        before: Lines of context before match (grep -B)
        after: Lines of context after match (grep -A)
        context: Lines of context before AND after (grep -C, overrides before/after)

    Returns:
        Filtered lines with line numbers (grep -n format: "LINE_NUM: line content")
        Empty string if no matches
    """
    if not text:
        return ""

    # Context parameter overrides before/after
    if context > 0:
        before = after = context

    # Compile regex pattern
    flags = timeout_regex.IGNORECASE if case_insensitive else 0
    compiled_pattern = timeout_regex.compile(pattern, flags)
    search_budget = _RegexSearchBudget(_CONSOLE_READ_REGEX_BUDGET_SECONDS)

    lines = text.splitlines()
    matching_indices = set()

    # Find matching lines
    for i, line in enumerate(lines):
        matches = bool(search_budget.search(compiled_pattern, line))
        if invert:
            matches = not matches
        if matches:
            matching_indices.add(i)

    # Add context lines
    indices_with_context = set()
    for idx in matching_indices:
        # Add lines before
        for b in range(max(0, idx - before), idx):
            indices_with_context.add(b)
        # Add matching line
        indices_with_context.add(idx)
        # Add lines after
        for a in range(idx + 1, min(len(lines), idx + after + 1)):
            indices_with_context.add(a)

    # Build output with line numbers (1-indexed, grep -n style)
    if not indices_with_context:
        return ""

    result = []
    for idx in sorted(indices_with_context):
        line_num = idx + 1  # 1-indexed line numbers
        result.append(f"{line_num}: {lines[idx]}")

    return "\n".join(result)


@serialized_console_operation
async def disconnect_console_impl(app: "IAppContext", node_name: str) -> str:
    """Disconnect console session

    Args:
        node_name: Name of the node

    Returns:
        JSON with status
    """
    success = await app.console.disconnect_by_node(node_name)

    return json.dumps(
        {
            "success": success,
            "node_name": node_name,
            "message": (
                "Disconnected successfully" if success else "No active session for this node"
            ),
        },
        indent=2,
    )


async def get_console_status_impl(app: "IAppContext", node_name: str) -> str:
    """Check console connection status for a node

    Shows connection state and buffer size. Does NOT show current prompt or
    device readiness - use read_console(diff=True) to check current state.

    Returns:
        JSON with ConsoleStatus:
        {
            "connected": true/false,
            "node_name": "Router1",
            "session_id": "uuid",  # null if not connected
            "host": "192.168.1.20",  # null if not connected
            "port": 5000,  # null if not connected
            "buffer_size": 1024,  # bytes accumulated
            "created_at": "2025-10-23T10:30:00"  # null if not connected
        }

    Use Cases:
    - Check if already connected before manual operations
    - Verify auto-connect succeeded
    - Monitor buffer size (>10MB triggers trim to 5MB)

    Note: Connection state does NOT indicate device readiness. A connected
    console may still be at login prompt, booting, or waiting for input.
    Use read_console() to check current prompt state.

    Args:
        node_name: Name of the node

    Example:
        status = get_console_status("R1")
        if status["connected"]:
            print(f"Buffer size: {status['buffer_size']} bytes")
        else:
            print("Not connected - next send/read will auto-connect")
    """
    if app.console.has_session(node_name):
        session_id = app.console.get_session_id(node_name)
        sessions = app.console.list_sessions()
        session_info = sessions.get(session_id, {})

        status = ConsoleStatus(
            connected=True,
            node_name=node_name,
            session_id=session_id,
            host=session_info.get("host"),
            port=session_info.get("port"),
            buffer_size=session_info.get("buffer_size"),
            created_at=session_info.get("created_at"),
        )
    else:
        status = ConsoleStatus(connected=False, node_name=node_name)

    return json.dumps(status.model_dump(), indent=2)


@serialized_console_operation
async def send_and_wait_console_impl(
    app: "IAppContext",
    node_name: str,
    command: str | None = None,
    wait_pattern: str | None = None,
    timeout: int = 30,
    raw: bool = False,
    handle_pagination: bool = False,
    pagination_patterns: list[str] | None = None,
    pagination_key: str = " ",
    _operation_mutation: bool = False,
) -> str:
    """Send command and wait for specific prompt pattern

    Combines send + wait + read into single operation. Useful for interactive
    workflows where you need to verify prompt before proceeding.

    BEST PRACTICE: Before using this tool, first check what the prompt looks like:
    1. Send "\n" with send_console() to wake the console
    2. Use read_console() to see the current prompt (e.g., "Router#", "[admin@MikroTik] >")
    3. Use that exact prompt pattern in wait_pattern parameter
    4. This ensures you wait for the right prompt and don't miss command output

    Workflow:
    1. Send command to console
    2. If wait_pattern provided: poll console until pattern appears or timeout
    3. If handle_pagination enabled: auto-detect pagination prompts and send pagination_key
    4. Return all output accumulated during wait

    Pagination Handling (GM-76, v0.53.4 fix):
    - When enabled, automatically detects pagination prompts like "--More--"
    - Sends pagination_key (default: space) to continue paging through output
    - Continues until final wait_pattern appears or timeout
    - Useful for commands with long output (e.g., "show bgp l2vpn evpn")
    - Pagination prompts are stripped from output while preserving all command data

    Args:
        node_name: Name of the node
        command: Command to send (include \n for newline), or None/empty to skip sending.
                 When None/empty: only waits for pattern without sending anything (wait-only mode)
        wait_pattern: Optional regex pattern to wait for (e.g., "Router[>#]", "Login:")
                      If None and command provided: waits 2 seconds and returns output
                      If None and no command: returns immediately with current diff
                      TIP: Check prompt first with read_console() to get exact pattern
        timeout: Maximum seconds to wait for pattern (default: 30)
        raw: If True, send command without escape sequence processing (default: False)
        handle_pagination: If True, auto-detect and handle pagination prompts (default: False)
        pagination_patterns: List of regex patterns for pagination prompts
                             Default: ["--More--", "---(more)---", "-- More --", r"--\\s*More\\s*--"]
        pagination_key: Key to send when pagination detected (default: " " for space)
                        Can be "\n" for enter, or any other character

    Returns:
        JSON with:
        {
            "output": "console output",  # Pagination prompts stripped, all data preserved
            "pattern_found": true/false,
            "timeout_occurred": true/false,
            "wait_time": 2.5,  # seconds actually waited
            "pagination_handled": 5  # count of pagination prompts handled (if handle_pagination=True)
        }

    Example - Best practice workflow:
        # Step 1: Check the prompt first
        send_console("R1", "\n")
        output = read_console("R1")  # Shows "Router#"

        # Step 2: Use that prompt pattern
        result = send_and_wait_console(
            "R1",
            "show ip interface brief\n",
            wait_pattern="Router#",  # Wait for exact prompt
            timeout=10
        )
        # Returns when "Router#" appears - command is complete

    Example - Handle pagination (GM-76):
        result = send_and_wait_console(
            "R1",
            "show bgp l2vpn evpn\n",
            wait_pattern="Router#",
            timeout=60,
            handle_pagination=True  # Auto-send space at --More-- prompts
        )
        # Returns when "Router#" appears, after paging through all output

    Example - Wait for login prompt:
        result = send_and_wait_console(
            "R1",
            "\n",
            wait_pattern="Login:",
            timeout=10
        )
        # Returns when "Login:" appears or after 10 seconds

    Example - No pattern (just wait 2s):
        result = send_and_wait_console("R1", "enable\n")
        # Sends command, waits 2s, returns output

    Example - Wait-only mode (no command, just wait for pattern):
        result = send_and_wait_console(
            "R1",
            command=None,  # Don't send anything
            wait_pattern="login:",  # Wait for this pattern
            timeout=60
        )
        # Returns when "login:" appears in console output
    """
    if command or handle_pagination:
        ensure_mutations_allowed("console command sent to guest")

    # Auto-connect
    error = await _auto_connect_console(app, node_name)
    if error:
        return json.dumps(
            {"error": error, "output": "", "pattern_found": False, "timeout_occurred": False},
            indent=2,
        )

    # Determine if we're in wait-only mode (no command to send)
    wait_only = not command  # True if command is None or empty string
    send_status: str | None = None
    if pagination_patterns is None:
        pagination_patterns = ["--More--", "---(more)---", "-- More --", r"--\s*More\s*--"]

    pagination_regexes = []
    if handle_pagination and wait_pattern:
        try:
            pagination_regexes = [timeout_regex.compile(pattern) for pattern in pagination_patterns]
        except timeout_regex.error:
            return create_error_response(
                error="Invalid pagination pattern",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="One of the pagination patterns is not a valid regular expression",
                suggested_action="Check pagination_patterns parameter",
                context={"pagination_pattern_count": len(pagination_patterns)},
            )

    pattern_re = None
    if wait_pattern:
        try:
            pattern_re = timeout_regex.compile(wait_pattern)
        except timeout_regex.error:
            return create_error_response(
                error="Invalid regex pattern",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="wait_pattern is not a valid regular expression",
                suggested_action="Check regex syntax and escape special characters",
                context={"parameter": "wait_pattern"},
            )

    # Only check terminal access and send if we have a command
    if not wait_only:
        assert command is not None  # Type narrowing for mypy
        # Check if terminal has been accessed (read) before sending
        if not app.console.has_accessed_terminal_by_node(node_name):
            return create_error_response(
                error=f"Cannot send to console for node '{node_name}' - terminal not accessed yet",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details="You must read the console first to understand the current terminal state (prompt, login screen, etc.) before sending commands",
                suggested_action="Check the terminal state with a console 'read' operation (mode 'last_page' or 'diff'), then retry sending",
                context={"node_name": node_name, "reason": "terminal_not_accessed"},
            )

        # Process escape sequences unless raw mode
        if not raw:
            # First handle escape sequences (backslash-escaped strings)
            command = command.replace("\\r\\n", "\r\n")  # \r\n → CR+LF
            command = command.replace("\\n", "\n")  # \n → LF
            command = command.replace("\\r", "\r")  # \r → CR
            command = command.replace("\\t", "\t")  # \t → tab
            command = command.replace("\\x1b", "\x1b")  # \x1b → ESC

            # Then normalize all newlines to LF for Unix/Linux compatibility
            # This handles copy-pasted multi-line text
            command = command.replace("\r\n", "\n")  # Normalize CRLF to LF
            command = command.replace("\r", "\n")  # Normalize CR to LF
            # Note: Don't convert to CRLF - Unix/Linux devices expect LF only
            # Windows/Cisco devices handle LF correctly via telnet protocol

        # Send command
        dispatch_token = set_mutation_dispatch_enabled(_operation_mutation)
        try:
            outcome = await app.console.send_by_node(node_name, command)
        finally:
            reset_mutation_dispatch_enabled(dispatch_token)
        if outcome.status != "sent":
            return _console_send_outcome_error(
                app,
                node_name,
                "send command to console",
                {},
                outcome,
                {
                    "output": "",
                    "pattern_found": False,
                    "timeout_occurred": False,
                    "wait_time": 0.0,
                },
            )
        send_status = outcome.status

    # Wait for pattern or timeout
    regex_budget = _RegexSearchBudget(_CONSOLE_WAIT_REGEX_BUDGET_SECONDS)
    start_time = time.time()
    pattern_found = False
    timeout_occurred = False
    accumulated_output = []  # Accumulate all output chunks
    pagination_count = 0

    if pattern_re is not None:
        # Poll console every 0.5s
        while (time.time() - start_time) < timeout:
            await asyncio.sleep(0.5)
            chunk = app.console.get_diff_by_node(node_name) or ""

            if chunk:
                accumulated_output.append(chunk)

            # Search the complete accumulated output so far
            full_output_so_far = "".join(accumulated_output)

            # Check for pagination prompts in LATEST CHUNK only (v0.53.4 fix)
            # This prevents re-detecting the same pagination prompt on every iteration
            if handle_pagination and pagination_regexes and chunk:
                pagination_detected = False
                matched_pattern = None
                for pag_re in pagination_regexes:
                    try:
                        match = regex_budget.search(pag_re, chunk)  # Search only new data
                    except TimeoutError:
                        return _console_pattern_timeout_response(
                            send_status,
                            "".join(accumulated_output),
                            round(time.time() - start_time, 2),
                            wait_only,
                            pagination_count if handle_pagination else None,
                        )
                    if match:
                        pagination_detected = True
                        matched_pattern = pag_re
                        break

                if pagination_detected:
                    # Send pagination key to continue paging
                    pagination_outcome = await app.console.send_by_node(node_name, pagination_key)
                    if pagination_outcome.status != "sent":
                        return _console_send_outcome_error(
                            app,
                            node_name,
                            "send pagination key to console",
                            {"pagination_handled": pagination_count},
                            pagination_outcome,
                            {
                                "output": "".join(accumulated_output),
                                "pattern_found": False,
                                "timeout_occurred": False,
                                "wait_time": round(time.time() - start_time, 2),
                                "pagination_handled": pagination_count,
                            },
                        )
                    send_status = pagination_outcome.status
                    pagination_count += 1

                    # Remove pagination prompt from accumulated output to keep output clean
                    # but preserve all actual command data
                    if matched_pattern:
                        try:
                            full_output_so_far = regex_budget.sub(
                                matched_pattern, "", full_output_so_far
                            )
                        except TimeoutError:
                            return _console_pattern_timeout_response(
                                send_status,
                                "".join(accumulated_output),
                                round(time.time() - start_time, 2),
                                wait_only,
                                pagination_count if handle_pagination else None,
                            )
                        accumulated_output = [full_output_so_far]

                    # Continue polling - don't check for final pattern yet
                    continue

            # Check for final pattern
            try:
                pattern_match = regex_budget.search(pattern_re, full_output_so_far)
            except TimeoutError:
                return _console_pattern_timeout_response(
                    send_status,
                    "".join(accumulated_output),
                    round(time.time() - start_time, 2),
                    wait_only,
                    pagination_count if handle_pagination else None,
                )
            if pattern_match:
                pattern_found = True
                break

        if not pattern_found:
            timeout_occurred = True
            # Get any remaining output after timeout
            final_chunk = app.console.get_diff_by_node(node_name) or ""
            if final_chunk:
                accumulated_output.append(final_chunk)
    else:
        # No pattern provided
        if wait_only:
            # Wait-only mode without pattern - return current diff immediately
            output_chunk = app.console.get_diff_by_node(node_name) or ""
            if output_chunk:
                accumulated_output.append(output_chunk)
        else:
            # Command was sent but no pattern - wait 2 seconds for response
            await asyncio.sleep(2)
            # Collect output after waiting
            output_chunk = app.console.get_diff_by_node(node_name) or ""
            if output_chunk:
                accumulated_output.append(output_chunk)

    wait_time = time.time() - start_time

    # Return all accumulated output
    final_output = "".join(accumulated_output)

    operation_uncertain = bool(wait_pattern and not pattern_found and send_status == "sent")
    result = {
        "status": "uncertain" if operation_uncertain else (
            "sent" if send_status == "sent" else "wait_completed"
        ),
        "send_status": send_status,
        "output": final_output,
        "pattern_found": pattern_found,
        "timeout_occurred": timeout_occurred,
        "wait_time": round(wait_time, 2),
        "wait_only": wait_only,
    }
    if operation_uncertain:
        result["error"] = "console_prompt_not_observed"

    # Add pagination count if pagination handling was enabled
    if handle_pagination:
        result["pagination_handled"] = pagination_count

    return json.dumps(result, indent=2)


@serialized_console_operation
async def send_keystroke_impl(
    app: "IAppContext",
    node_name: str,
    key: str | None = None,
    repeat: int = 1,
    wait_pattern: str | None = None,
    timeout: int = 30,
    keys: list[str] | None = None,
) -> str:
    """Send special keystroke(s) to console (auto-connects if needed)

    Sends special keys like arrows, function keys, control sequences for
    navigating menus, editing in vim, or TUI applications.

    Supported Keys:
    - Navigation: "up", "down", "left", "right", "home", "end", "pageup", "pagedown"
    - Editing: "enter", "backspace", "delete", "tab", "esc", "space"
    - Control: "ctrl_c", "ctrl_d", "ctrl_z", "ctrl_a", "ctrl_e"
    - Function: "f1" through "f12"

    Modes of Operation:
    1. Single key (default): Send one keystroke
    2. Repeated key: Send same key N times (use 'repeat' parameter)
    3. Key sequence: Send multiple different keys (use 'keys' parameter)
    4. Pattern-based: Keep sending key until pattern appears (use 'wait_pattern')

    Args:
        node_name: Name of the node
        key: Special key to send (e.g., "up", "enter", "ctrl_c", "space")
              Ignored if 'keys' parameter provided
        repeat: Number of times to send the key (default: 1)
                Max: 100 (safety limit)
        wait_pattern: Optional regex pattern - keep sending key until pattern appears
                      Overrides 'repeat' parameter
        timeout: Max seconds to wait when using wait_pattern (default: 30)
        keys: List of keys to send in sequence (e.g., ["esc", "esc", "esc"])
              When provided, overrides 'key' and 'repeat' parameters

    Returns:
        JSON with operation results or error message

    Example - Navigate menu (repeat):
        send_keystroke("R1", key="down", repeat=3)

    Example - Page through output (pattern-based):
        send_keystroke("R1", key="space", wait_pattern="Router#", timeout=60)

    Example - Key sequence:
        send_keystroke("R1", keys=["esc", "esc", ":wq", "enter"])

    Example - Exit vim:
        send_keystroke("R1", "esc")
        send_console("R1", ":wq\n")
    """
    ensure_mutations_allowed("console keystroke sent to guest")

    # Auto-connect if needed
    error = await _auto_connect_console(app, node_name)
    if error:
        return error

    # Check if terminal has been accessed (read) before sending
    if not app.console.has_accessed_terminal_by_node(node_name):
        return create_error_response(
            error=f"Cannot send keystroke to console for node '{node_name}' - terminal not accessed yet",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details="You must read the console first to understand the current terminal state (prompt, login screen, etc.) before sending keystrokes",
            suggested_action="Check the terminal state with a console 'read' operation (mode 'last_page' or 'diff'), then retry sending",
            context={"node_name": node_name, "reason": "terminal_not_accessed"},
        )

    # Map key names to escape sequences
    SPECIAL_KEYS = {
        # Navigation
        "up": "\x1b[A",
        "down": "\x1b[B",
        "right": "\x1b[C",
        "left": "\x1b[D",
        "home": "\x1b[H",
        "end": "\x1b[F",
        "pageup": "\x1b[5~",
        "pagedown": "\x1b[6~",
        # Editing
        "enter": "\r\n",
        "backspace": "\x7f",
        "delete": "\x1b[3~",
        "tab": "\t",
        "esc": "\x1b",
        "space": " ",
        # Control sequences
        "ctrl_c": "\x03",
        "ctrl_d": "\x04",
        "ctrl_z": "\x1a",
        "ctrl_a": "\x01",
        "ctrl_e": "\x05",
        # Function keys
        "f1": "\x1bOP",
        "f2": "\x1bOQ",
        "f3": "\x1bOR",
        "f4": "\x1bOS",
        "f5": "\x1b[15~",
        "f6": "\x1b[17~",
        "f7": "\x1b[18~",
        "f8": "\x1b[19~",
        "f9": "\x1b[20~",
        "f10": "\x1b[21~",
        "f11": "\x1b[23~",
        "f12": "\x1b[24~",
    }

    # Parameter validation
    if keys is None and key is None:
        return validation_error(
            message="Either 'key' or 'keys' parameter must be provided",
            parameter="key/keys",
            value=None,
            valid_values=["key: <key_name>", "keys: [<key1>, <key2>, ...]"],
        )

    if repeat < 1 or repeat > 100:
        return validation_error(
            message="Invalid repeat count",
            parameter="repeat",
            value=repeat,
            valid_values=["1-100"],
        )

    # Mode 1: Key sequence (multiple different keys)
    if keys is not None:
        for idx, key_name in enumerate(keys):
            if key_name.lower() not in SPECIAL_KEYS:
                return validation_error(
                    message=f"Unknown key at index {idx}",
                    parameter=f"keys[{idx}]",
                    value=key_name,
                    valid_values=sorted(SPECIAL_KEYS.keys()),
                )

        keystrokes_sent = 0

        for idx, k in enumerate(keys):
            k_lower = k.lower()
            keystroke = SPECIAL_KEYS[k_lower]
            outcome = await app.console.send_by_node(node_name, keystroke)
            if outcome.status != "sent":
                return _console_send_outcome_error(
                    app,
                    node_name,
                    "send keystroke sequence",
                    {
                        "key_index": idx,
                        "keystrokes_sent": keystrokes_sent,
                        "remaining_keys_not_attempted": len(keys) - idx - 1,
                    },
                    outcome,
                    {"mode": "sequence", "total_keys": len(keys)},
                )
            keystrokes_sent += 1
            if idx < len(keys) - 1:  # Add small delay between keys (except last)
                await asyncio.sleep(0.1)

        return json.dumps(
            {
                "status": "sent" if keystrokes_sent else "completed",
                "send_status": "sent" if keystrokes_sent else "not_applicable",
                "success": True,
                "mode": "sequence",
                "keystrokes_sent": keystrokes_sent,
                "total_keys": len(keys),
                "guest_acknowledged": False,
            },
            indent=2,
        )

    # Validate single key parameter
    if key is None:
        return validation_error(
            message="'key' parameter required when 'keys' not provided",
            parameter="key",
            value=None,
            valid_values=sorted(SPECIAL_KEYS.keys()),
        )

    key_lower = key.lower()
    if key_lower not in SPECIAL_KEYS:
        return validation_error(
            message="Unknown key",
            parameter="key",
            value=key,
            valid_values=sorted(SPECIAL_KEYS.keys()),
        )

    keystroke = SPECIAL_KEYS[key_lower]

    # Mode 2: Pattern-based (keep sending until pattern appears)
    if wait_pattern is not None:
        try:
            pattern_re = timeout_regex.compile(wait_pattern)
        except timeout_regex.error:
            return create_error_response(
                error="Invalid regex pattern",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="wait_pattern is not a valid regular expression",
                suggested_action="Check regex syntax and escape special characters",
                context={"parameter": "wait_pattern"},
            )

        start_time = time.time()
        regex_budget = _RegexSearchBudget(_CONSOLE_WAIT_REGEX_BUDGET_SECONDS)
        keystrokes_sent = 0
        pattern_found = False
        accumulated_output = []

        # Poll console and send keystroke repeatedly until pattern found or timeout
        while (time.time() - start_time) < timeout:
            # Send keystroke
            outcome = await app.console.send_by_node(node_name, keystroke)
            if outcome.status != "sent":
                return _console_send_outcome_error(
                    app,
                    node_name,
                    "send repeated keystroke",
                    {"key": key, "keystrokes_sent": keystrokes_sent, "mode": "pattern_based"},
                    outcome,
                    {
                        "output": "".join(accumulated_output),
                        "pattern_found": False,
                        "timeout_occurred": False,
                        "wait_time": round(time.time() - start_time, 2),
                    },
                )
            keystrokes_sent += 1

            # Wait for output
            await asyncio.sleep(0.5)
            chunk = app.console.get_diff_by_node(node_name) or ""

            if chunk:
                accumulated_output.append(chunk)

            # Check if pattern found
            full_output = "".join(accumulated_output)
            try:
                pattern_match = regex_budget.search(pattern_re, full_output)
            except TimeoutError:
                return json.dumps(
                    {
                        "status": "uncertain" if keystrokes_sent else "error",
                        "send_status": "uncertain" if keystrokes_sent else None,
                        "error": "console_pattern_timeout",
                        "success": False,
                        "mode": "pattern_based",
                        "keystrokes_sent": keystrokes_sent,
                        "pattern_found": False,
                        "timeout_occurred": False,
                        "wait_time": round(time.time() - start_time, 2),
                        "output": full_output,
                        "guest_acknowledged": False,
                    },
                    indent=2,
                )
            if pattern_match:
                pattern_found = True
                break

        wait_time = time.time() - start_time

        return json.dumps(
            {
                "status": "uncertain"
                if keystrokes_sent and not pattern_found
                else "sent"
                if keystrokes_sent
                else "wait_completed",
                "send_status": "sent" if keystrokes_sent else None,
                "success": pattern_found,
                "mode": "pattern_based",
                "keystrokes_sent": keystrokes_sent,
                "pattern_found": pattern_found,
                "timeout_occurred": not pattern_found,
                "wait_time": round(wait_time, 2),
                "output": "".join(accumulated_output),
                "guest_acknowledged": False,
                **(
                    {"error": "console_pattern_not_observed_after_send"}
                    if keystrokes_sent and not pattern_found
                    else {}
                ),
            },
            indent=2,
        )

    # Mode 3: Repeated key (send same key N times)
    if repeat > 1:
        keystrokes_sent = 0
        for i in range(repeat):
            outcome = await app.console.send_by_node(node_name, keystroke)
            if outcome.status != "sent":
                return _console_send_outcome_error(
                    app,
                    node_name,
                    "send repeated keystroke",
                    {
                        "key": key,
                        "keystrokes_sent": keystrokes_sent,
                        "remaining_repeats_not_attempted": repeat - i - 1,
                    },
                    outcome,
                    {"mode": "repeat", "repeat": repeat},
                )
            keystrokes_sent += 1
            if i < repeat - 1:  # Add small delay between keystrokes (except last)
                await asyncio.sleep(0.1)

        return json.dumps(
            {
                "status": "sent",
                "send_status": "sent",
                "success": True,
                "mode": "repeat",
                "keystrokes_sent": keystrokes_sent,
                "repeat": repeat,
                "guest_acknowledged": False,
            },
            indent=2,
        )

    # Mode 4: Single keystroke (default)
    outcome = await app.console.send_by_node(node_name, keystroke)
    if outcome.status != "sent":
        return _console_send_outcome_error(
            app, node_name, "send keystroke", {"key": key}, outcome
        )
    return json.dumps(
        {
            "status": "sent",
            "send_status": "sent",
            "success": True,
            "guest_acknowledged": False,
        },
        indent=2,
    )


async def console_batch_impl(app: "IAppContext", operations: list[dict]) -> str:
    """Execute multiple console operations in batch with validation

    Two-phase execution:
    1. VALIDATE ALL operations (check nodes exist, required params present)
    2. EXECUTE ALL operations (only if all valid, sequential execution)

    Args:
        app: Application context
        operations: List of operation dicts, each containing:
            {
                "type": "send" | "send_and_wait" | "read" | "keystroke",
                "node_name": "NodeName",
                ...other parameters specific to operation type
            }

            Operation types and their parameters:

            - "send": Send data to console
                node_name (str): Node name
                data (str): Data to send
                raw (bool, optional): Send without escape sequence processing

            - "send_and_wait": Send command and wait for pattern
                node_name (str): Node name
                command (str): Command to send
                wait_pattern (str, optional): Regex pattern to wait for
                timeout (int, optional): Max seconds to wait
                raw (bool, optional): Send without escape sequence processing

            - "read": Read console output
                node_name (str): Node name
                mode (str, optional): "diff" (default), "last_page", "num_pages", "all"
                pages (int, optional): Number of pages (only with mode="num_pages")
                pattern (str, optional): Grep regex pattern
                case_insensitive (bool, optional): Case insensitive grep
                invert (bool, optional): Invert grep match
                before (int, optional): Context lines before match
                after (int, optional): Context lines after match
                context (int, optional): Context lines before AND after

            - "keystroke": Send special keystroke
                node_name (str): Node name
                key (str): Key to send (up, down, enter, ctrl_c, etc.)

    Returns:
        JSON with execution results:
        {
            "completed": [0, 1, 2],  // Indices of successful operations
            "failed": [3],  // Confirmed pre-dispatch failures
            "uncertain": [4],  // Possible delivery; no later operation is attempted
            "skipped": [5],  // Includes not_attempted operations after uncertainty
            "results": [
                {
                    "operation_index": 0,
                    "success": true,
                    "operation_type": "send_and_wait",
                    "node_name": "R1",
                    "result": {...}  // Operation-specific result
                },
                ...
            ],
            "total_operations": 4,
            "execution_time": 5.3
        }
    """
    import time

    start_time = time.time()
    output_bytes_used = 0

    # Validation: Check all operations first
    VALID_TYPES = {"send", "send_and_wait", "read", "keystroke"}

    for idx, op in enumerate(operations):
        # Check required fields
        if "type" not in op:
            return validation_error(
                message=f"Operation {idx} missing required field 'type'",
                parameter="operations",
                value=op,
                valid_values=list(VALID_TYPES),
            )

        if op["type"] not in VALID_TYPES:
            return validation_error(
                message="Invalid console batch operation type",
                parameter=f"operations[{idx}].type",
                value=op["type"],
                valid_values=list(VALID_TYPES),
            )

        if "node_name" not in op:
            return create_error_response(
                error=f"Operation {idx} missing required field 'node_name'",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="All operations must specify 'node_name'",
                suggested_action="Add 'node_name' field to operation",
                context={"operation_index": idx, "operation": op},
            )

        # Type-specific validation
        op_type = op["type"]
        node_name = op["node_name"]

        if op_type == "send":
            if "data" not in op:
                return create_error_response(
                    error=f"Operation {idx} (type='send') missing required parameter 'data'",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details="send operations require 'data' parameter",
                    suggested_action="Add 'data' field to operation",
                    context={"operation_index": idx, "node_name": node_name},
                )

        elif op_type == "send_and_wait":
            # command is optional - if not provided, operates in wait-only mode
            pass

        elif op_type == "keystroke":
            if "key" not in op:
                return create_error_response(
                    error=f"Operation {idx} (type='keystroke') missing required parameter 'key'",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details="keystroke operations require 'key' parameter",
                    suggested_action="Add 'key' field to operation",
                    context={"operation_index": idx, "node_name": node_name},
                )

    if get_mutation_policy() == "read_only":
        blocked_operations = [
            idx
            for idx, op in enumerate(operations)
            if op["type"] in {"send", "keystroke"}
            or (
                op["type"] == "send_and_wait"
                and (bool(op.get("command")) or bool(op.get("handle_pagination", False)))
            )
        ]
        if blocked_operations:
            blocked_set = set(blocked_operations)
            return json.dumps(
                {
                    "status": "blocked_by_policy",
                    "mutation_policy": "read_only",
                    "message": "No console operation was attempted because this batch contains guest input.",
                    "blocked_operations": blocked_operations,
                    "completed": [],
                    "failed": [],
                    "skipped": list(range(len(operations))),
                    "results": [
                        {
                            "operation_index": idx,
                            "operation_type": op["type"],
                            "node_name": op["node_name"],
                            "success": False,
                            "status": "not_attempted",
                            "reason": (
                                "Blocked by read-only policy."
                                if idx in blocked_set
                                else "The entire batch was stopped before execution because another operation was blocked."
                            ),
                        }
                        for idx, op in enumerate(operations)
                    ],
                    "total_operations": len(operations),
                    "execution_time": round(time.time() - start_time, 2),
                },
                indent=2,
            )

    # Validation passed - check for first-time access safety
    # Safety: If terminal never accessed before, only allow read operations
    results = []
    completed_indices = []
    failed_indices = []
    uncertain_indices = []
    skipped_indices = []
    stop_after_uncertain = False

    # Collect unique node names and check access status
    nodes_accessed_status = {}
    for op in operations:
        node_name = op["node_name"]
        if node_name not in nodes_accessed_status:
            nodes_accessed_status[node_name] = app.console.has_accessed_terminal_by_node(node_name)

    # Determine if we need read-only mode for any nodes
    read_only_nodes = {node for node, accessed in nodes_accessed_status.items() if not accessed}

    for idx, op in enumerate(operations):
        op_type = op["type"]
        node_name = op["node_name"]

        if stop_after_uncertain:
            skipped_indices.append(idx)
            results.append(
                {
                    "operation_index": idx,
                    "success": False,
                    "operation_type": op_type,
                    "node_name": node_name,
                    "status": "not_attempted",
                    "reason": "Batch stopped after an earlier console operation had an uncertain outcome.",
                }
            )
            continue

        # Safety check: Skip non-read operations for unaccessed terminals
        if node_name in read_only_nodes and op_type != "read":
            skipped_indices.append(idx)
            results.append(
                {
                    "operation_index": idx,
                    "success": False,
                    "operation_type": op_type,
                    "node_name": node_name,
                    "skipped": True,
                    "reason": f"Terminal '{node_name}' not accessed before - only read operations allowed in first batch",
                }
            )
            continue

        operation_output_truncated = False
        try:
            # Execute operation based on type
            if op_type == "send":
                result = await send_console_impl(app, node_name, op["data"], op.get("raw", False))

            elif op_type == "send_and_wait":
                result = await send_and_wait_console_impl(
                    app,
                    node_name,
                    op.get("command"),  # Optional: omitted -> wait-only mode
                    op.get("wait_pattern"),
                    op.get("timeout", 30),
                    op.get("raw", False),
                    op.get("handle_pagination", False),
                    op.get("pagination_patterns"),
                    op.get("pagination_key", " "),
                )

            elif op_type == "read":
                result = await read_console_impl(
                    app,
                    node_name,
                    op.get("mode", "diff"),
                    op.get("pages", 1),
                    op.get("pattern"),
                    op.get("case_insensitive", False),
                    op.get("invert", False),
                    op.get("before", 0),
                    op.get("after", 0),
                    op.get("context", 0),
                )

            elif op_type == "keystroke":
                result = await send_keystroke_impl(app, node_name, op["key"])

            if op_type == "read" and isinstance(result, str):
                result, operation_output_truncated, retained_bytes = _truncate_console_output(
                    result,
                    _CONSOLE_BATCH_OUTPUT_BYTES - output_bytes_used,
                )
                output_bytes_used += retained_bytes
            output_metadata = (
                {"output_truncated": True} if operation_output_truncated else {}
            )

            # Check if result is an error (error responses are JSON strings with "error" field)
            try:
                result_dict = json.loads(result) if isinstance(result, str) else result
                if op_type == "send_and_wait" and isinstance(result_dict, dict):
                    helper_output = result_dict.get("output")
                    if isinstance(helper_output, str):
                        (
                            result_dict["output"],
                            helper_output_truncated,
                            retained_bytes,
                        ) = _truncate_console_output(
                            helper_output,
                            _CONSOLE_BATCH_OUTPUT_BYTES - output_bytes_used,
                        )
                        output_bytes_used += retained_bytes
                        if helper_output_truncated:
                            result_dict["output_truncated"] = True
                if isinstance(result_dict, dict) and result_dict.get("status") == "uncertain":
                    uncertain_indices.append(idx)
                    results.append(
                        {
                            "operation_index": idx,
                            "success": False,
                            "status": "uncertain",
                            "operation_type": op_type,
                            "node_name": node_name,
                            "result": result_dict,
                            **output_metadata,
                        }
                    )
                    stop_after_uncertain = True
                elif isinstance(result_dict, dict) and "error" in result_dict:
                    # Operation failed
                    failed_indices.append(idx)
                    results.append(
                        {
                            "operation_index": idx,
                            "success": False,
                            "operation_type": op_type,
                            "node_name": node_name,
                            "error": result_dict,
                            **output_metadata,
                        }
                    )
                else:
                    # Operation succeeded
                    completed_indices.append(idx)
                    results.append(
                        {
                            "operation_index": idx,
                            "success": True,
                            "operation_type": op_type,
                            "node_name": node_name,
                            "result": result_dict if isinstance(result_dict, dict) else result,
                            **output_metadata,
                        }
                    )
            except (json.JSONDecodeError, TypeError):
                # Non-JSON result (like "Sent successfully" string)
                completed_indices.append(idx)
                results.append(
                    {
                        "operation_index": idx,
                        "success": True,
                        "operation_type": op_type,
                        "node_name": node_name,
                        "result": result,
                        **output_metadata,
                    }
                )

        except Exception as e:
            may_have_sent = op_type in {"send", "keystroke"} or (
                op_type == "send_and_wait"
                and (bool(op.get("command")) or bool(op.get("handle_pagination", False)))
            )
            if may_have_sent:
                uncertain_indices.append(idx)
                results.append(
                    {
                        "operation_index": idx,
                        "success": False,
                        "status": "uncertain",
                        "send_status": "uncertain",
                        "operation_type": op_type,
                        "node_name": node_name,
                        "error": {
                            "error": "console_operation_outcome_unknown",
                            "error_type": type(e).__name__,
                            "details": (
                                "The operation failed and its dispatch state could not be "
                                "established. No later batch operation was attempted."
                            ),
                        },
                    }
                )
                stop_after_uncertain = True
            else:
                failed_indices.append(idx)
                results.append(
                    {
                        "operation_index": idx,
                        "success": False,
                        "operation_type": op_type,
                        "node_name": node_name,
                        "error": {
                            "error": redacted_exception_summary(e, label="Console operation"),
                            "error_code": ErrorCode.INTERNAL_ERROR.value,
                            "details": f"Unexpected error executing {op_type} operation",
                            "suggested_action": "Check operation parameters and node status",
                        },
                    }
                )

        # GM-108: say when the console was reopened (or could not be) during this op
        notice = app.console.pop_notice_by_node(node_name)
        if isinstance(notice, str) and notice:
            results[-1].setdefault("warnings", []).append(notice)

    execution_time = time.time() - start_time

    # Build response with optional safety warnings
    response = {
        "status": (
            "uncertain"
            if uncertain_indices
            else "partial"
            if failed_indices or skipped_indices
            else "completed"
        ),
        "completed": completed_indices,
        "failed": failed_indices,
        "uncertain": uncertain_indices,
        "skipped": skipped_indices,
        "results": results,
        "total_operations": len(operations),
        "execution_time": round(execution_time, 2),
    }

    # Add safety policy note if any operations were skipped due to read-first policy
    if read_only_nodes and skipped_indices:
        response["safety_policy"] = {
            "read_first_enforced": True,
            "affected_nodes": sorted(read_only_nodes),
            "message": "Non-read operations skipped for terminals not accessed before. Read console first, then execute write operations in a separate batch.",
        }

    return json.dumps(response, indent=2)


@serialized_console_operation
async def send_readonly_ios_show_impl(
    app: "IAppContext",
    node_name: str,
    command_id: str,
    hostname: str,
    interface_name: str | None = None,
    neighbor_router_id: str | None = None,
) -> str:
    """Run one fixed IOS show command without opening the arbitrary console sender.

    This is an internal read-only exception for typed observers. The caller chooses a
    command ID, never command text; all interpolated values are strictly validated.
    """
    if not isinstance(hostname, str) or re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", hostname) is None:
        return json.dumps({"error": "ios_prompt_hostname_invalid", "output": ""})
    if command_id == "show_version":
        command = "show version"
    elif command_id == "interface_brief":
        command = "show ip interface brief"
    elif command_id == "bgp_summary":
        command = "show ip bgp summary"
    elif command_id == "ospf_interface":
        if (
            not isinstance(interface_name, str)
            or _READONLY_IOS_INTERFACE_RE.fullmatch(interface_name) is None
            or interface_name.casefold() == "gigabitethernet0/0"
        ):
            return json.dumps({"error": "ios_interface_name_invalid", "output": ""})
        command = f"show ip ospf interface {interface_name}"
    elif command_id == "ospf_neighbor":
        if (
            not isinstance(interface_name, str)
            or _READONLY_IOS_INTERFACE_RE.fullmatch(interface_name) is None
            or interface_name.casefold() == "gigabitethernet0/0"
            or not isinstance(neighbor_router_id, str)
            or _READONLY_IOS_ROUTER_ID_RE.fullmatch(neighbor_router_id) is None
        ):
            return json.dumps({"error": "ios_neighbor_query_parameters_invalid", "output": ""})
        try:
            parsed_router_id = ipaddress.IPv4Address(neighbor_router_id)
        except ipaddress.AddressValueError:
            return json.dumps({"error": "ios_neighbor_query_parameters_invalid", "output": ""})
        if (
            str(parsed_router_id) != neighbor_router_id
            or parsed_router_id.is_unspecified
            or parsed_router_id.is_multicast
            or parsed_router_id.is_loopback
            or parsed_router_id.is_link_local
            or parsed_router_id.is_reserved
        ):
            return json.dumps({"error": "ios_neighbor_query_parameters_invalid", "output": ""})
        command = f"show ip ospf neighbor {interface_name} {neighbor_router_id}"
    else:
        return json.dumps({"error": "readonly_ios_command_not_allowlisted", "output": ""})

    connect_error = await _auto_connect_console(app, node_name)
    if connect_error:
        return json.dumps({"error": "console_unavailable", "output": ""})
    if not app.console.has_accessed_terminal_by_node(node_name):
        return json.dumps({"error": "console_terminal_not_observed", "output": ""})
    try:
        sent = await asyncio.wait_for(
            app.console.send_by_node(node_name, command + "\n"),
            timeout=2.0,
        )
    except asyncio.TimeoutError:
        return json.dumps(
            {
                "status": "uncertain",
                "send_status": "uncertain",
                "error": "readonly_console_send_timeout",
                "output": "",
            }
        )
    except Exception:
        return json.dumps(
            {
                "status": "uncertain",
                "send_status": "uncertain",
                "error": "readonly_console_send_error",
                "output": "",
            }
        )
    if sent.status != "sent":
        status = sent.status
        return json.dumps(
            {
                "status": status,
                "send_status": status,
                "error": (
                    "readonly_console_send_uncertain"
                    if status == "uncertain"
                    else "readonly_console_send_failed"
                ),
                "output": "",
            }
        )

    prompt = re.compile(rf"(?m)^{re.escape(hostname)}#\s*$")
    start = time.monotonic()
    chunks: list[str] = []
    byte_count = 0
    while time.monotonic() - start < _READONLY_IOS_SHOW_TIMEOUT_SECONDS:
        await asyncio.sleep(0.25)
        try:
            chunk = app.console.get_diff_by_node(node_name) or ""
        except Exception:
            return json.dumps(
                {
                    "status": "uncertain",
                    "send_status": "sent",
                    "error": "readonly_console_output_read_error",
                    "output": "",
                }
            )
        if not isinstance(chunk, str):
            return json.dumps(
                {
                    "status": "uncertain",
                    "send_status": "sent",
                    "error": "readonly_console_output_invalid",
                    "output": "",
                }
            )
        if chunk:
            try:
                byte_count += len(chunk.encode("utf-8"))
            except UnicodeEncodeError:
                return json.dumps(
                    {
                        "status": "uncertain",
                        "send_status": "sent",
                        "error": "readonly_console_output_invalid_encoding",
                        "output": "",
                    }
                )
            if byte_count > _READONLY_IOS_SHOW_MAX_BYTES:
                return json.dumps(
                    {
                        "status": "uncertain",
                        "send_status": "sent",
                        "error": "readonly_console_output_too_large",
                        "output": "",
                    }
                )
            chunks.append(chunk)
        accumulated = "".join(chunks)
        if "--More--" in accumulated:
            return json.dumps(
                {
                    "status": "uncertain",
                    "send_status": "sent",
                    "error": "readonly_console_pagination_detected",
                    "output": "",
                }
            )
        if prompt.search(accumulated):
            return json.dumps(
                {
                    "send_status": "sent",
                    "output": accumulated,
                    "pattern_found": True,
                    "timeout_occurred": False,
                    "wait_time": time.monotonic() - start,
                }
            )
    return json.dumps(
        {
            "send_status": "sent",
            "output": "".join(chunks),
            "pattern_found": False,
            "timeout_occurred": True,
            "wait_time": time.monotonic() - start,
        }
    )
