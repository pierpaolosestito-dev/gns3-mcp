"""
SSH Proxy Service - FastAPI Application

Provides REST API for SSH automation using Netmiko with dual storage:
- Continuous buffer (real-time stream)
- Command history (per-command audit trail)

Port: 8022 (SSH-like mnemonic)
"""

__version__ = "0.5.13"

import asyncio
import base64
import binascii
import hmac
import ipaddress
import logging
import os
import stat
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Path as ApiPath, Query, Request, WebSocket
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

from .models import (
    BridgeInfo,
    BufferResponse,
    CleanupRequest,
    CleanupResponse,
    CommandResponse,
    ConfigureSSHRequest,
    ConfigureSSHResponse,
    ErrorResponse,
    HistoryResponse,
    HTTPClientRequest,
    HTTPClientResponse,
    HTTPProxyDevice,
    HTTPProxyRequest,
    HTTPProxyResponse,
    Job,
    JobStatusResponse,
    ProxyPingRequest,
    ProxyPingResponse,
    ReadBufferRequest,
    SendCommandRequest,
    SendConfigSetRequest,
    SessionStatusResponse,
    SSHConnectionError,
    TFTPFile,
    TFTPRequest,
    TFTPResponse,
    TopologyInfo,
    WidgetInfo,
    WidgetRequest,
    WidgetResponse,
)
from .ssh_limits import (
    MAX_HISTORY_LIMIT,
    MAX_HISTORY_SEARCH_CHARS,
    MAX_NODE_NAME_CHARS,
    MAX_SSH_REQUEST_BODY_BYTES,
    SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS,
)
from .session_manager import (
    SSHActiveJobLimitError,
    SSHRegexFilterError,
    SSHSessionBusyError,
    SSHSessionConfigMismatchError,
    SSHSessionLimitError,
    SSHSessionManager,
    SSHProxyShuttingDownError,
)
from .docker_discovery import DockerProxyDiscovery
from .controller_config import load_controller_settings
from .widget_manager import WidgetAuthorizationError, WidgetManager, WidgetOperationError
from .tftp_storage import (
    MAX_TFTP_FILE_BYTES,
    MAX_TFTP_FILES,
    MAX_TFTP_TOTAL_BYTES,
    TFTP_ROOT,
    TFTPStorageLimitError,
    open_tftp_file,
    open_tftp_root,
    scan_tftp_inventory,
    stat_tftp_entry,
    validate_tftp_filename,
)
from .http_egress import (
    HTTP_EGRESS_POLICY,
    HTTPEgressDenied,
    HTTPRequestLimitError,
)
from .http_proxy_relay import HTTP_PROXY_METHODS, relay_http_request, relay_websocket

# ============================================================================
# Logging Configuration
# ============================================================================

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s - %(name)s - %(message)s',
    datefmt='%H:%M:%S %d.%m.%Y'
)
logger = logging.getLogger(__name__)
PROXY_RUN_MODE = os.getenv("PROXY_RUN_MODE", "lab")
if PROXY_RUN_MODE not in {"main", "lab"}:
    raise RuntimeError("PROXY_RUN_MODE must be main or lab")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

# ============================================================================
# Application Lifecycle
# ============================================================================

session_manager: Optional[SSHSessionManager] = None
proxy_discovery: Optional[DockerProxyDiscovery] = None
widget_manager: Optional[WidgetManager] = None


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise RuntimeError(f"{name} must be true or false")


def _ssh_admission_http_error(error: Exception) -> HTTPException:
    if isinstance(error, SSHProxyShuttingDownError):
        return HTTPException(
            status_code=503,
            detail={
                "error": "SSH proxy is shutting down",
                "error_code": error.error_code,
                "details": "The proxy is not accepting new SSH sessions or jobs.",
            },
        )
    if isinstance(error, SSHSessionLimitError):
        return HTTPException(
            status_code=429,
            detail={
                "error": "SSH session quota reached",
                "error_code": error.error_code,
                "details": "The proxy has reached its configured SSH session limit.",
            },
        )
    return HTTPException(
        status_code=429,
        detail={
            "error": "SSH active-job quota reached",
            "error_code": error.error_code,
            "details": "The proxy has reached its configured active-job limit.",
        },
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize and cleanup resources"""
    global session_manager, proxy_discovery, widget_manager
    session_sweeper_task: Optional[asyncio.Task] = None

    proxy_api_key = os.getenv("PROXY_API_KEY", "")
    if len(proxy_api_key) < 32 or "\n" in proxy_api_key or "\r" in proxy_api_key:
        raise RuntimeError("PROXY_API_KEY must be configured with at least 32 characters")

    logger.info("SSH Proxy Service starting...")
    session_manager = SSHSessionManager()

    # Static registry is preferred. Optional auto-discovery is read from the
    # isolated helper snapshot; this API process never accesses Docker Engine.
    proxy_discovery = DockerProxyDiscovery()

    # Traffic widgets scan /proc for host ubridge processes and can mutate GNS3
    # drawings. Keep this feature disabled by default.
    widget_manager = None
    if _env_flag("WIDGET_MANAGER_ENABLED", False):
        controller = load_controller_settings()
        widget_manager = WidgetManager(
            controller=controller,
            proxy_id=os.getenv("PROXY_ID", "main")
        )
        await widget_manager.initialize()
        logger.info("Widget manager initialized")
    else:
        logger.info("Widget manager disabled (set WIDGET_MANAGER_ENABLED=true to opt in)")

    session_sweeper_task = asyncio.create_task(session_manager.run_session_ttl_sweeper())

    if PROXY_RUN_MODE == "main":
        logger.info("SSH Proxy API ready on internal loopback port 8080")
    else:
        logger.info("GNS3-managed SSH Proxy API ready on port 8022")

    yield

    # Cleanup on shutdown
    logger.info("SSH Proxy Service shutting down...")

    if session_manager:
        # Close admission first. The sweeper exits through its stop event, and
        # the bounded drain waits without cancelling Netmiko worker tasks.
        session_manager.begin_shutdown()
        pending_work = await session_manager.drain_active_work(
            SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS,
            additional_tasks=(session_sweeper_task,),
        )
        if any(pending_work.values()):
            logger.warning(
                "SSH shutdown drain deadline reached; preserving state for %s active jobs, "
                "%s session creations, and %s background tasks",
                pending_work["jobs"],
                pending_work["session_creations"],
                pending_work["background_tasks"],
            )
        else:
            logger.info("SSH jobs, session creations, and TTL sweeper drained")

        # cleanup_sessions skips targets whose per-node lock/job is still in
        # use, so a timed-out Netmiko worker keeps its connection and state.
        await session_manager.cleanup_sessions(keep_nodes=[], clean_all=True)

    # Shutdown preserves controller drawings and persists local widget state.
    if widget_manager:
        try:
            await widget_manager.shutdown()
        except Exception as e:
            logger.warning(f"Widget manager shutdown failed: {e}")

    if proxy_discovery:
        proxy_discovery.close()
    logger.info("SSH Proxy Service stopped")


# ============================================================================
# FastAPI App
# ============================================================================

app = FastAPI(
    title="GNS3 SSH Proxy",
    description="SSH automation proxy for GNS3 network labs with Netmiko, TFTP, and HTTP reverse proxy",
    version=__version__,
    lifespan=lifespan
)


class SSHRequestBodyLimitMiddleware:
    """Bound full and chunked request bodies before Pydantic parses SSH inputs."""

    def __init__(self, app, max_bytes: int = MAX_SSH_REQUEST_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path != "/ssh" and not path.startswith("/ssh/"):
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length", b"")
        if raw_length.isdigit() and int(raw_length) > self.max_bytes:
            response = JSONResponse(
                status_code=413,
                content={"detail": "SSH request body exceeds the 1 MiB limit."},
            )
            await response(scope, receive, send)
            return

        received_bytes = 0

        async def limited_receive():
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail="SSH request body exceeds the 1 MiB limit.",
                    )
            return message

        await self.app(scope, limited_receive, send)


app.add_middleware(SSHRequestBodyLimitMiddleware)


@app.exception_handler(RequestValidationError)
async def handle_request_validation_error(request: Request, exc: RequestValidationError):
    """Do not echo credential-bearing SSH request fields in FastAPI's 422 body."""
    if request.url.path.startswith("/ssh/"):
        return JSONResponse(
            status_code=422,
            content={
                "detail": {
                    "error": "Invalid SSH request",
                    "details": "One or more SSH request fields are invalid.",
                }
            },
        )
    return await request_validation_exception_handler(request, exc)

# Add CORS middleware to allow internal proxies to check main proxy availability
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins (internal proxies on various ports)
    allow_credentials=True,
    allow_methods=["GET"],  # Only need GET for /version check
    allow_headers=["*"],
)


def _has_valid_proxy_credentials(request: Request) -> bool:
    """Validate HTTP Basic credentials without logging the supplied secret."""
    expected_key = os.getenv("PROXY_API_KEY", "")
    authorization = request.headers.get("authorization", "")
    try:
        scheme, encoded = authorization.split(" ", 1)
        if scheme.lower() != "basic":
            return False
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        username, supplied_key = decoded.split(":", 1)
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return False

    return (
        bool(expected_key)
        and hmac.compare_digest(username.encode("utf-8"), b"proxy")
        and hmac.compare_digest(supplied_key.encode("utf-8"), expected_key.encode("utf-8"))
    )


@app.middleware("http")
async def require_proxy_authentication(request: Request, call_next):
    """Protect every FastAPI route except the minimal public health check."""
    public_health_probe = request.url.path == "/health" and request.method in {"GET", "HEAD"}
    if not public_health_probe and not _has_valid_proxy_credentials(request):
        return JSONResponse(
            status_code=401,
            content={"detail": "Proxy authentication required"},
            headers={"WWW-Authenticate": 'Basic realm="GNS3 SSH Proxy"'},
        )
    return await call_next(request)


# ============================================================================
# Endpoints
# ============================================================================

@app.get("/health")
async def health_check():
    """
    Health check endpoint

    Returns service health status, name, and version.
    """
    return {
        "status": "healthy",
        "service": "gns3-ssh-proxy",
        "version": app.version
    }


@app.get("/version")
async def get_version():
    """
    Get service version

    Returns the SSH proxy service version number.
    Useful for tracking deployed versions and compatibility checking.

    Returns:
        Version information (version string and service name)
    """
    return {
        "version": app.version,
        "service": "gns3-ssh-proxy",
        "features": ["ssh_automation", "proxy_discovery"]
    }


@app.get("/api/proxy-mode")
async def get_proxy_mode():
    """
    Get proxy mode (main or internal)

    Detects if running inside a GNS3-managed container (internal proxy)
    or as standalone main proxy. GNS3 mounts /gns3/init.sh for containers
    it manages.

    For internal proxies, also returns the main proxy URL constructed from
    CONTROLLER_HOST environment variable.

    Returns:
        mode: "main" or "internal"
        main_proxy_url: URL to main proxy (only for internal mode)
    """
    # GNS3 mounts /gns3/init.sh for containers it manages
    is_gns3_container = os.path.exists("/gns3/init.sh")

    result = {"mode": "internal" if is_gns3_container else "main"}

    if is_gns3_container:
        # Return main proxy port as array of digits
        # GNS3's HTTP console proxy modifies port numbers in responses (e.g., "8022" -> "5016")
        # Encoding as [8, 0, 2, 2] bypasses this modification
        # Frontend uses browser's window.location.hostname (same host user accessed)
        result["main_proxy_port_digits"] = [8, 0, 2, 2]

    return result


@app.post("/ssh/configure", response_model=ConfigureSSHResponse)
async def configure_ssh(request: ConfigureSSHRequest):
    """
    Create or reuse an SSH session bound to an exact connection configuration.

    A different target/account/settings for an existing node requires force_recreate.
    Reconfiguration is rejected while a command/configuration job is active.

    This endpoint accepts guest credentials in an ordinary request body. It does not
    provide protected secret input; do not put passwords in chat, console commands,
    project docs, or examples. Configure guest accounts out of band and use this endpoint
    only after an approved secret-handling process is available.

    Returns:
        Session info if successful

    Raises:
        HTTPException 400: SSH connection failed (with redacted error)
        HTTPException 409: Session is busy or bound to a different configuration
    """
    try:
        session_id, error = await session_manager.create_session(
            node_name=request.node_name,
            device_config=request.device,
            force_recreate=request.force_recreate,
            session_timeout=request.session_timeout  # Per-session timeout (v0.27.0)
        )

        if error:
            # SSH connection failed
            raise HTTPException(
                status_code=400,
                detail=ErrorResponse(
                    error=error.error,
                    details=error.details,
                    ssh_connection_error=error
                ).model_dump()
            )

        # Success
        return ConfigureSSHResponse(
            session_id=session_id,
            node_name=request.node_name,
            connected=True,
            device_type=request.device.device_type,
            host=request.device.host,
            version=app.version
        )

    except SSHSessionConfigMismatchError as e:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "SSH session configuration mismatch",
                "error_code": e.error_code,
                "details": "This node name has an active session for different SSH settings. Set force_recreate=true to replace it.",
            },
        ) from None
    except SSHSessionBusyError as e:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "SSH session busy",
                "error_code": e.error_code,
                "details": "The session cannot be reconfigured while a command/configuration job is running.",
            },
        ) from None
    except (SSHSessionLimitError, SSHProxyShuttingDownError) as e:
        raise _ssh_admission_http_error(e) from None
    except HTTPException:
        raise
    except Exception as e:
        logger.error("SSH configuration request failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="SSH configuration failed",
                details="The proxy could not establish the requested session.",
            ).model_dump()
        )


@app.post("/ssh/send_command", response_model=CommandResponse)
async def send_command(request: SendCommandRequest):
    """
    Execute show command with adaptive async

    Creates Job immediately, polls for wait_timeout seconds.
    Returns output if completes, else returns job_id for polling.

    For long-running commands (e.g., 15-minute installations):
    - Set read_timeout up to 900 seconds (the maximum accepted value)
    - Set wait_timeout=0 to return job_id immediately
    - Poll GET /ssh/job/{node_name}/{job_id} for scoped status

    Returns:
        CommandResponse with completed=True/False, job_id, output

    Raises:
        HTTPException 404: No session for node_name
    """
    if not session_manager.has_session(request.node_name):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {request.node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    try:
        result = await session_manager.send_command_adaptive(
            node_name=request.node_name,
            command=request.command,
            wait_timeout=request.wait_timeout,
            expect_string=request.expect_string,
            read_timeout=request.read_timeout,
            strip_prompt=request.strip_prompt,
            strip_command=request.strip_command
        )

        return CommandResponse(**result)

    except SSHSessionBusyError as e:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "SSH session busy",
                "error_code": e.error_code,
                "details": "A command/configuration job is already running for this SSH session.",
            },
        ) from None
    except (SSHActiveJobLimitError, SSHProxyShuttingDownError) as e:
        raise _ssh_admission_http_error(e) from None
    except Exception as e:
        logger.error("SSH command request failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Command execution failed",
                details="The proxy could not complete the SSH command.",
            ).model_dump()
        )


@app.post("/ssh/send_config_set", response_model=CommandResponse)
async def send_config_set(request: SendConfigSetRequest):
    """
    Send configuration commands

    Creates Job immediately, uses adaptive async pattern.

    Returns:
        CommandResponse with job_id and output
    """
    if not session_manager.has_session(request.node_name):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {request.node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    try:
        result = await session_manager.send_config_set_adaptive(
            node_name=request.node_name,
            config_commands=request.config_commands,
            wait_timeout=request.wait_timeout,
            exit_config_mode=request.exit_config_mode
        )

        return CommandResponse(**result)

    except SSHSessionBusyError as e:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "SSH session busy",
                "error_code": e.error_code,
                "details": "A command/configuration job is already running for this SSH session.",
            },
        ) from None
    except (SSHActiveJobLimitError, SSHProxyShuttingDownError) as e:
        raise _ssh_admission_http_error(e) from None
    except Exception as e:
        logger.error("SSH configuration command request failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Configuration commands failed",
                details="The proxy could not complete the SSH configuration operation.",
            ).model_dump()
        )


@app.post("/ssh/read_buffer", response_model=BufferResponse)
async def read_buffer(request: ReadBufferRequest):
    """
    Read continuous buffer with optional grep filtering

    Modes:
    - diff: New output since last read (default)
    - last_page: Last ~25 lines
    - num_pages: Last N pages (~25 lines per page)
    - all: Entire buffer (WARNING: May be very large!)

    Grep Parameters (optional):
    - pattern: Regex pattern to filter output
    - case_insensitive: Ignore case (grep -i)
    - invert: Return non-matching lines (grep -v)
    - before/after/context: Context lines (grep -B/-A/-C)

    Returns:
        BufferResponse with output (filtered if pattern provided) and buffer_size
    """
    if not session_manager.has_session(request.node_name):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {request.node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    # Validate pages parameter
    if request.pages != 1 and request.mode != "num_pages":
        raise HTTPException(
            status_code=400,
            detail=ErrorResponse(
                error="Invalid parameters",
                details="'pages' parameter can only be used with mode='num_pages'"
            ).model_dump()
        )

    try:
        output, output_truncated, diff_cursor_advanced = session_manager.get_buffer(
            request.node_name,
            request.mode,
            request.pages,
            pattern=request.pattern,
            case_insensitive=request.case_insensitive,
            invert=request.invert,
            before=request.before,
            after=request.after,
            context=request.context
        )
        session_info = session_manager.get_session_info(request.node_name)

        return BufferResponse(
            output=output,
            output_truncated=output_truncated,
            buffer_retention_truncated=session_info.buffer_retention_truncated,
            diff_cursor_advanced=diff_cursor_advanced,
            buffer_size=session_info.buffer_size_bytes,
        )

    except SSHRegexFilterError as e:
        raise HTTPException(
            status_code=400,
            detail={"error": "Buffer filter rejected", "details": str(e)},
        ) from None
    except Exception as e:
        logger.error("SSH buffer read failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Buffer read failed",
                details="The proxy could not read the requested session buffer.",
            ).model_dump()
        )


@app.get("/ssh/history/{node_name}", response_model=HistoryResponse)
async def get_history(
    node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS),
    limit: int = Query(default=50, ge=1, le=MAX_HISTORY_LIMIT),
    search: Optional[str] = Query(default=None, max_length=MAX_HISTORY_SEARCH_CHARS),
):
    """
    List command history in execution order

    Returns:
        HistoryResponse with job summaries

    Query Parameters:
    - limit: Max number of jobs to return (default: 50, max: 100)
    - search: Filter by command text (case-insensitive)
    """
    if not session_manager.has_session(node_name):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    try:
        jobs = session_manager.get_history(node_name, limit, search)
        session_info = session_manager.get_session_info(node_name)

        return HistoryResponse(
            node_name=node_name,
            total_commands=len(session_info.jobs),
            jobs=jobs
        )

    except Exception as e:
        logger.error("SSH history read failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="History retrieval failed",
                details="The proxy could not read the requested session history.",
            ).model_dump()
        )


def _job_status_response(job: Job, include_output: bool) -> JobStatusResponse:
    output_size_bytes = len(job.output.encode("utf-8", errors="replace"))
    return JobStatusResponse(
        job_id=job.job_id,
        node_name=job.node_name,
        status=job.status,
        started_at=job.started_at,
        completed_at=job.completed_at,
        execution_time=job.execution_time,
        output_truncated=job.output_truncated,
        output_evicted=job.output_evicted,
        output_size_bytes=output_size_bytes,
        output=job.output if include_output else None,
        error=job.error if include_output else None,
    )


def _job_not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail=ErrorResponse(
            error="Job not found",
            details="No job exists for the requested node and ID.",
        ).model_dump(),
    )


@app.get(
    "/ssh/history/{node_name}/{job_id}",
    response_model=JobStatusResponse,
    response_model_exclude_none=True,
)
async def get_job_output(
    node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS),
    job_id: str = ApiPath(..., min_length=36, max_length=36),
    include_output: bool = Query(default=False),
):
    """
    Get scoped status and optionally the command output.

    Returns:
        Job status by default; output and error only with include_output=true.
    """
    try:
        job = session_manager.get_job(node_name, job_id)
        if not job or job.node_name != node_name:
            raise _job_not_found()
        return _job_status_response(job, include_output)

    except HTTPException:
        raise
    except ValueError:
        raise _job_not_found() from None
    except Exception as e:
        logger.error("SSH job retrieval failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Job retrieval failed",
                details="The proxy could not read the requested job.",
            ).model_dump()
        )


@app.get("/ssh/status/{node_name}", response_model=SessionStatusResponse)
async def get_status(node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS)):
    """
    Check SSH session status

    Returns:
        SessionStatusResponse with connection info
    """
    if not session_manager.has_session(node_name):
        # Return disconnected status
        return SessionStatusResponse(
            connected=False,
            node_name=node_name,
            session_id=None,
            device_type=None,
            host=None,
            buffer_size=0,
            total_commands=0,
            created_at=None,
            persist=False
        )

    try:
        session_info = session_manager.get_session_info(node_name)

        return SessionStatusResponse(
            connected=True,
            node_name=node_name,
            session_id=session_info.session_id,
            device_type=session_info.device_type,
            host=session_info.host,
            buffer_size=len(session_info.buffer.encode("utf-8", errors="replace")),
            total_commands=len(session_info.jobs),
            created_at=session_info.created_at,
            persist=False
        )

    except Exception as e:
        logger.error("SSH status read failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Status check failed",
                details="The proxy could not read the requested session status.",
            ).model_dump()
        )


@app.get(
    "/ssh/job/{node_name}/{job_id}",
    response_model=JobStatusResponse,
    response_model_exclude_none=True,
)
async def get_job_status(
    node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS),
    job_id: str = ApiPath(..., min_length=36, max_length=36),
    include_output: bool = Query(default=False),
):
    """
    Check a job only within the requested node's SSH session.

    Returns:
        Job status by default; output and error only with include_output=true.
    """
    try:
        job = session_manager.get_job(node_name, job_id)
        if not job or job.node_name != node_name:
            raise _job_not_found()
        return _job_status_response(job, include_output)
    except HTTPException:
        raise
    except ValueError:
        raise _job_not_found() from None
    except Exception as e:
        logger.error("SSH job status read failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Job status check failed",
                details="The proxy could not read the requested job.",
            ).model_dump(),
        )


@app.post("/ssh/cleanup", response_model=CleanupResponse)
async def cleanup_sessions(request: CleanupRequest):
    """
    Clean orphaned/all SSH sessions

    Useful when project changes (different IP addresses on same node names).

    Returns:
        CleanupResponse with cleaned, kept, and busy nodes
    """
    try:
        cleaned, kept, busy = await session_manager.cleanup_sessions(
            keep_nodes=request.keep_nodes,
            clean_all=request.clean_all
        )

        return CleanupResponse(
            cleaned=cleaned,
            kept=kept,
            busy=busy,
        )

    except Exception as e:
        logger.error("SSH session cleanup failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Cleanup failed",
                details="The proxy could not complete session cleanup.",
            ).model_dump()
        )


# ============================================================================
# Proxy Discovery Endpoints
# ============================================================================

@app.get("/proxy/registry")
async def get_proxy_registry():
    """
    Return configured/discovered lab proxies and local service status.

    Static out-of-band entries work without Docker Engine access. Optional
    automatic discovery is read from the isolated helper's bounded snapshot.

    Returns:
        JSON object with:
        - available: bool - Whether at least one registry source is available
        - discovery_mode: str - static, isolated_helper, static_and_helper, or unavailable
        - proxies: list - Discovered lab proxies
        - count: int - Number of proxies found
        - tftp_enabled: bool | None - TFTP UDP runtime status (unknown from this service)
        - tftp_port: int - TFTP server port (69)
        - tftp_root: str - TFTP directory path
        - http_proxy_enabled: bool | None - Nginx runtime status (unknown from this service)
        - http_proxy_devices: list - Registered devices for reverse proxy

    Example response:
        {
            "available": true,
            "discovery_mode": "static",
            "proxies": [
                {
                    "proxy_id": "7217fd86-302f-460b-b764-5b96c9310f67",
                    "hostname": "A-PROXY",
                    "project_id": "2de2a4cc-0418-4280-880b-e283051f7d9d",
                    "url": "http://192.168.1.20:5005",
                    "console_port": 5005,
                    "image": "chistokhinsv/gns3-ssh-proxy:latest",
                    "discovered_via": "static_config"
                }
            ],
            "count": 1,
            "tftp_enabled": null,
            "tftp_port": 69,
            "tftp_root": "/opt/gns3-ssh-proxy/tftp",
            "http_proxy_enabled": null,
            "service_status_note": "Nginx and UDP TFTP run in separate Compose services; inspect Compose health/profile state.",
            "http_proxy_devices": [...]
        }

    Notes:
        - Static URLs are validated here and checked against the MCP-side
          SSH_PROXY_ALLOWED_HOSTS policy before credentials are sent.
        - Proxy IDs are persistent GNS3 node UUIDs (survive container recreation).
    """
    try:
        proxies = await proxy_discovery.discover_proxies() if proxy_discovery else []
        registry_available = bool(proxy_discovery and proxy_discovery.registry_available)
        discovery_mode = proxy_discovery.discovery_mode if proxy_discovery else "unavailable"

        return {
            "available": registry_available,
            "discovery_mode": discovery_mode,
            "proxies": [p.to_dict() for p in proxies],
            "count": len(proxies),
            "message": None if registry_available else "No proxy registry source is configured.",
            "tftp_enabled": None,
            "tftp_port": 69,
            "tftp_root": str(TFTP_ROOT),
            "http_proxy_enabled": None,
            "service_status_note": (
                "Nginx and UDP TFTP run in separate Compose services; their process state "
                "is not observable from the FastAPI container. Use Compose health/profile state."
            ),
            "http_proxy_devices": list(http_proxy_devices.values())
        }

    except Exception as e:
        logger.error("Proxy registry lookup failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Proxy discovery failed",
                details="The proxy registry could not be read; inspect server logs.",
            ).model_dump()
        )


# ============================================================================
# Typed proxy diagnostics
# ============================================================================

PROXY_PING_OUTPUT_LIMIT = 4096
PROXY_PING_ENABLED = _env_flag("PROXY_PING_ENABLED", False)


@app.post("/local/ping", response_model=ProxyPingResponse)
async def local_ping(request: ProxyPingRequest):
    """Run a bounded ICMP check against a literal IP, without a shell."""
    if not PROXY_PING_ENABLED:
        raise HTTPException(status_code=404, detail="Proxy ping is disabled in this deployment")
    started_at = time.monotonic()
    try:
        target = ipaddress.ip_address(request.target)
    except ValueError:
        raise HTTPException(status_code=422, detail="target must be a literal IPv4 or IPv6 address")

    command = ["ping", "-n", "-c", str(request.count), "-W", str(request.timeout_seconds)]
    if target.version == 6:
        command.append("-6")
    command.append(str(target))
    deadline = request.count * (request.timeout_seconds + 1) + 3

    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            output_bytes, _ = await asyncio.wait_for(process.communicate(), timeout=deadline)
        except asyncio.TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            output_bytes, _ = await process.communicate()
            output = output_bytes.decode("utf-8", errors="replace")[:PROXY_PING_OUTPUT_LIMIT]
            return ProxyPingResponse(
                success=False,
                target=str(target),
                count=request.count,
                timeout_seconds=request.timeout_seconds,
                output=output,
                execution_time=round(time.monotonic() - started_at, 3),
                error="Ping exceeded its enforced execution deadline",
            )
        except asyncio.CancelledError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.communicate()
            raise

        output = output_bytes.decode("utf-8", errors="replace")[:PROXY_PING_OUTPUT_LIMIT]
        return ProxyPingResponse(
            success=process.returncode == 0,
            target=str(target),
            count=request.count,
            timeout_seconds=request.timeout_seconds,
            output=output,
            execution_time=round(time.monotonic() - started_at, 3),
            error=None if process.returncode == 0 else "No successful ping result",
        )
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="The ping utility is unavailable")
    except Exception:
        logger.exception("Typed proxy ping failed")
        raise HTTPException(status_code=500, detail="Typed proxy ping failed")


# ============================================================================
# TFTP Management (v0.3.0)
# ============================================================================

TFTP_CONTROL_MAX_BYTES = 8 * 1024
TFTP_UPLOAD_TIMEOUT_SECONDS = 60.0
_TFTP_STORAGE_LOCK = asyncio.Lock()


def _iter_tftp_file(file_fd: int, file_size: int):
    """Stream only the size observed from the already-open file descriptor."""
    remaining = file_size
    while remaining > 0:
        chunk = os.read(file_fd, min(64 * 1024, remaining))
        if not chunk:
            return
        remaining -= len(chunk)
        yield chunk

@app.post("/tftp", response_model=TFTPResponse)
async def tftp_management(request: Request):
    """
    List/delete TFTP files or report service status. Binary transfers use the
    separate streaming PUT/GET /tftp/file routes.
    """
    declared_length = request.headers.get("content-length")
    if declared_length:
        try:
            if int(declared_length, 10) > TFTP_CONTROL_MAX_BYTES:
                raise HTTPException(status_code=413, detail="TFTP control request is too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length")

    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > TFTP_CONTROL_MAX_BYTES:
            raise HTTPException(status_code=413, detail="TFTP control request is too large")
    try:
        control = TFTPRequest.model_validate_json(bytes(body))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid TFTP control request")

    try:
        if control.action in {"upload", "download"}:
            raise HTTPException(
                status_code=410,
                detail="Binary transfers now use PUT or GET /tftp/file",
            )

        if control.action == "list":
            async with _TFTP_STORAGE_LOCK:
                root_fd = open_tftp_root()
                try:
                    records, file_count, total_bytes = scan_tftp_inventory(root_fd)
                finally:
                    os.close(root_fd)
            return TFTPResponse(
                success=True,
                action="list",
                files=[TFTPFile(**record) for record in records],
                file_count=file_count,
                total_bytes=total_bytes,
                max_file_bytes=MAX_TFTP_FILE_BYTES,
                max_total_bytes=MAX_TFTP_TOTAL_BYTES,
                max_files=MAX_TFTP_FILES,
                message=(
                    "Storage is over the configured total-byte limit; delete files before uploading."
                    if total_bytes > MAX_TFTP_TOTAL_BYTES
                    else None
                ),
            )

        if control.action == "delete":
            if not control.filename:
                raise HTTPException(status_code=400, detail="filename required for delete")
            try:
                filename = validate_tftp_filename(control.filename)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            async with _TFTP_STORAGE_LOCK:
                root_fd = open_tftp_root()
                try:
                    entry_stat = stat_tftp_entry(root_fd, filename)
                    if entry_stat is None:
                        raise HTTPException(status_code=404, detail="TFTP file not found")
                    if not stat.S_ISREG(entry_stat.st_mode):
                        raise HTTPException(status_code=400, detail="TFTP entry is not a regular file")
                    os.unlink(filename, dir_fd=root_fd)
                finally:
                    os.close(root_fd)
            return TFTPResponse(
                success=True,
                action="delete",
                message=f"Deleted {filename}",
            )

        if control.action == "status":
            return TFTPResponse(
                success=True,
                action="status",
                message=(
                    "UDP TFTP is managed by the separate Compose tftp-udp profile; "
                    "its live process state is not observable from the API service."
                ),
                udp_enabled=None,
                max_file_bytes=MAX_TFTP_FILE_BYTES,
                max_total_bytes=MAX_TFTP_TOTAL_BYTES,
                max_files=MAX_TFTP_FILES,
            )
        raise HTTPException(status_code=400, detail="Unknown TFTP action")

    except HTTPException:
        raise
    except TFTPStorageLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail="TFTP storage is unavailable") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="TFTP storage operation is not permitted") from exc
    except (OSError, RuntimeError) as exc:
        logger.warning("[TFTP] Storage control operation failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="TFTP storage operation failed") from exc


@app.put("/tftp/file", response_model=TFTPResponse)
async def tftp_upload_file(
    request: Request,
    filename: str = Query(..., min_length=1, max_length=128),
    overwrite: bool = Query(default=False),
):
    """Upload a raw binary body into the confined TFTP root."""
    try:
        filename = validate_tftp_filename(filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    declared_length = request.headers.get("content-length")
    if declared_length:
        try:
            if int(declared_length, 10) > MAX_TFTP_FILE_BYTES:
                raise HTTPException(status_code=413, detail="TFTP file exceeds the configured limit")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length")

    root_fd: int | None = None
    temp_fd: int | None = None
    temp_name: str | None = None
    async with _TFTP_STORAGE_LOCK:
        try:
            root_fd = open_tftp_root()
            current_stat = stat_tftp_entry(root_fd, filename)
            if current_stat is not None and not stat.S_ISREG(current_stat.st_mode):
                raise HTTPException(status_code=400, detail="TFTP entry is not a regular file")
            if current_stat is not None and not overwrite:
                raise HTTPException(
                    status_code=409,
                    detail="TFTP file already exists; set overwrite=true to replace it",
                )

            _, file_count, total_bytes = scan_tftp_inventory(root_fd)
            if current_stat is None and file_count >= MAX_TFTP_FILES:
                raise HTTPException(status_code=413, detail="TFTP file-count limit reached")

            temp_name = f".upload-{os.urandom(16).hex()}"
            create_flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            # Keep the in-progress file unreadable to the read-only UDP user.
            temp_fd = os.open(temp_name, create_flags, 0o600, dir_fd=root_fd)
            bytes_written = 0
            try:
                async with asyncio.timeout(TFTP_UPLOAD_TIMEOUT_SECONDS):
                    async for chunk in request.stream():
                        if bytes_written + len(chunk) > MAX_TFTP_FILE_BYTES:
                            raise HTTPException(
                                status_code=413,
                                detail="TFTP file exceeds the configured limit",
                            )
                        view = memoryview(chunk)
                        while view:
                            written = os.write(temp_fd, view)
                            if written <= 0:
                                raise OSError("TFTP storage write made no progress")
                            view = view[written:]
                        bytes_written += len(chunk)
            except TimeoutError as exc:
                raise HTTPException(status_code=408, detail="TFTP upload timed out") from exc

            projected_total = total_bytes - (current_stat.st_size if current_stat else 0) + bytes_written
            if projected_total > MAX_TFTP_TOTAL_BYTES:
                raise HTTPException(status_code=413, detail="TFTP storage total-byte limit reached")

            # The authenticated API user owns HTTP-created files; the TFTP UID
            # can read them but cannot modify them through unauthenticated UDP.
            os.fchmod(temp_fd, 0o640)
            os.fsync(temp_fd)
            os.close(temp_fd)
            temp_fd = None

            if overwrite:
                os.replace(
                    temp_name,
                    filename,
                    src_dir_fd=root_fd,
                    dst_dir_fd=root_fd,
                )
            else:
                os.link(
                    temp_name,
                    filename,
                    src_dir_fd=root_fd,
                    dst_dir_fd=root_fd,
                    follow_symlinks=False,
                )
                os.unlink(temp_name, dir_fd=root_fd)
            temp_name = None
            os.fsync(root_fd)
            return TFTPResponse(
                success=True,
                action="upload",
                message=f"Uploaded {filename} ({bytes_written} bytes)",
                file_count=file_count + (1 if current_stat is None else 0),
                total_bytes=projected_total,
                max_file_bytes=MAX_TFTP_FILE_BYTES,
                max_total_bytes=MAX_TFTP_TOTAL_BYTES,
                max_files=MAX_TFTP_FILES,
            )
        except HTTPException:
            raise
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail="TFTP file already exists") from exc
        except TFTPStorageLimitError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail="TFTP storage is unavailable") from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail="TFTP storage operation is not permitted") from exc
        except (OSError, RuntimeError) as exc:
            logger.warning("[TFTP] Upload failed (%s)", type(exc).__name__)
            raise HTTPException(status_code=500, detail="TFTP upload failed") from exc
        finally:
            if temp_fd is not None:
                os.close(temp_fd)
            if root_fd is not None:
                if temp_name is not None:
                    try:
                        os.unlink(temp_name, dir_fd=root_fd)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        logger.warning("[TFTP] Could not remove an incomplete upload")
                os.close(root_fd)


@app.get("/tftp/file")
async def tftp_download_file(filename: str = Query(..., min_length=1, max_length=128)):
    """Download a bounded regular file as a streaming octet response."""
    root_fd: int | None = None
    try:
        filename = validate_tftp_filename(filename)
        root_fd = open_tftp_root()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail="TFTP storage is unavailable") from exc
    except (OSError, RuntimeError) as exc:
        logger.warning("[TFTP] Download root open failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="TFTP storage is unavailable") from exc

    try:
        file_fd, file_stat = open_tftp_file(root_fd, filename)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="TFTP file not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="TFTP file is not readable") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OSError as exc:
        logger.warning("[TFTP] Download open failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="TFTP file could not be opened") from exc
    finally:
        os.close(root_fd)

    if file_stat.st_size > MAX_TFTP_FILE_BYTES:
        os.close(file_fd)
        raise HTTPException(status_code=413, detail="TFTP file exceeds the configured limit")

    return StreamingResponse(
        _iter_tftp_file(file_fd, file_stat.st_size),
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(file_stat.st_size),
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
        background=BackgroundTask(os.close, file_fd),
    )


# ============================================================================
# HTTP Client (v0.3.0)
# ============================================================================

@app.post("/http-client", response_model=HTTPClientResponse)
async def http_client(request: HTTPClientRequest):
    """
    Make HTTP/HTTPS requests to lab devices (CRUD-style with action parameter)

    Useful for checking device APIs, health endpoints, retrieving data.
    **Reverse HTTP/HTTPS proxy available** at http://proxy:8022/http-proxy/
    for external device web UI access without SSH tunnel.

    Actions:
        - get: Make HTTP GET request to device URL
        - status: Check if URL is reachable

    Args:
        request: HTTPClientRequest with action, url, timeout, verify_ssl, headers

    Returns:
        HTTPClientResponse with status_code, content, headers, or reachability

    Examples:
        # GET request
        POST /http-client {"action": "get", "url": "http://10.1.1.1/api/health"}

        # Check reachability
        POST /http-client {"action": "status", "url": "https://10.1.1.1:443"}

        # Custom headers
        POST /http-client {
            "action": "get",
            "url": "http://10.1.1.1/api/data",
            "headers": {"Authorization": "Bearer token123"}
        }
    """
    try:
        target = HTTP_EGRESS_POLICY.validate_url(request.url)
        if request.timeout > HTTP_EGRESS_POLICY.max_timeout_seconds:
            raise HTTPRequestLimitError("Request timeout exceeds the configured limit")
        headers = HTTP_EGRESS_POLICY.validate_headers(request.headers)
    except HTTPEgressDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except HTTPRequestLimitError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    method = "GET" if request.action == "get" else "HEAD"
    safe_response_headers: dict[str, str] = {}
    safe_header_names = {
        "cache-control",
        "content-length",
        "content-type",
        "date",
        "etag",
        "last-modified",
    }
    response_header_bytes = 0
    response_bytes = 0
    response_limit = HTTP_EGRESS_POLICY.max_client_response_bytes

    try:
        timeout = httpx.Timeout(request.timeout)
        limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
        async with asyncio.timeout(request.timeout):
            async with httpx.AsyncClient(
                verify=request.verify_ssl,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
                limits=limits,
            ) as client:
                async with client.stream(method, request.url, headers=headers) as response:
                    for name, value in response.headers.items():
                        if name.lower() not in safe_header_names:
                            continue
                        field_bytes = len(name.encode("utf-8")) + len(value.encode("utf-8"))
                        if response_header_bytes + field_bytes > HTTP_EGRESS_POLICY.max_response_header_bytes:
                            break
                        safe_response_headers[name] = value
                        response_header_bytes += field_bytes

                    if request.action == "status":
                        return HTTPClientResponse(
                            success=True,
                            action="status",
                            reachable=200 <= response.status_code < 500,
                            status_code=response.status_code,
                        )

                    content_length = response.headers.get("content-length")
                    if content_length and content_length.isascii() and content_length.isdigit():
                        if int(content_length, 10) > response_limit:
                            return HTTPClientResponse(
                                success=False,
                                action="get",
                                status_code=response.status_code,
                                headers=safe_response_headers,
                                response_bytes=0,
                                error=f"Response exceeds the configured {response_limit}-byte limit",
                            )

                    chunks: list[bytes] = []
                    async for chunk in response.aiter_bytes():
                        if len(chunk) > response_limit - response_bytes:
                            return HTTPClientResponse(
                                success=False,
                                action="get",
                                status_code=response.status_code,
                                headers=safe_response_headers,
                                response_bytes=response_bytes,
                                error=f"Response exceeds the configured {response_limit}-byte limit",
                            )
                        response_bytes += len(chunk)
                        chunks.append(chunk)

                    body = b"".join(chunks)
                    try:
                        content = body.decode(response.encoding or "utf-8", errors="replace")
                    except LookupError:
                        content = body.decode("utf-8", errors="replace")
                    return HTTPClientResponse(
                        success=True,
                        action="get",
                        status_code=response.status_code,
                        content=content,
                        headers=safe_response_headers,
                        response_bytes=response_bytes,
                    )
    except (httpx.TimeoutException, TimeoutError):
        logger.warning("[HTTP-CLIENT] Upstream request exceeded its timeout")
        return HTTPClientResponse(
            success=False,
            action=request.action,
            error=f"Request timed out after at most {request.timeout}s",
        )
    except httpx.RequestError as exc:
        logger.warning("[HTTP-CLIENT] Upstream request failed (%s)", type(exc).__name__)
        if request.action == "status":
            return HTTPClientResponse(success=True, action="status", reachable=False)
        return HTTPClientResponse(
            success=False,
            action=request.action,
            error="Upstream request failed; target details were omitted",
        )
    except Exception as exc:
        logger.error("[HTTP-CLIENT] Unexpected failure (%s)", type(exc).__name__)
        return HTTPClientResponse(
            success=False,
            action=request.action,
            error="HTTP client failed; target details were omitted",
        )


# ============================================================================
# HTTP Reverse Proxy (v0.3.0)
# ============================================================================


@app.api_route("/http-proxy/{host_port}", methods=HTTP_PROXY_METHODS)
async def http_proxy_relay_root(request: Request, host_port: str):
    """Relay a device HTTP request through the bounded egress gateway."""
    return await relay_http_request(request, host_port)


@app.api_route("/http-proxy/{host_port}/{path:path}", methods=HTTP_PROXY_METHODS)
async def http_proxy_relay_path(request: Request, host_port: str, path: str):
    """Relay a device HTTP request while preserving its path and query."""
    return await relay_http_request(request, host_port)


@app.websocket("/http-proxy/{host_port}")
async def http_proxy_websocket_root(websocket: WebSocket, host_port: str):
    """Relay a bounded device WebSocket after checking proxy auth and Origin."""
    await relay_websocket(websocket, host_port)


@app.websocket("/http-proxy/{host_port}/{path:path}")
async def http_proxy_websocket_path(websocket: WebSocket, host_port: str, path: str):
    """Relay a bounded device WebSocket while preserving its path and query."""
    await relay_websocket(websocket, host_port)

# Simple in-memory device registry (would be persistent in production)
http_proxy_devices: dict = {}

@app.post("/http-proxy", response_model=HTTPProxyResponse)
async def http_proxy_management(request: HTTPProxyRequest):
    """
    Manage HTTP/HTTPS reverse proxy (CRUD-style with action parameter)

    Nginx reverse proxy exposes device web UIs through port 8022.
    Access devices at: http://proxy-host:8022/http-proxy/{device_ip}:{port}/path

    Actions:
        - register: Register device for proxying
        - unregister: Remove device from proxy
        - list: List registered devices
        - reload: Reload nginx configuration (automatic on register/unregister)

    Args:
        request: HTTPProxyRequest with action and device details

    Returns:
        HTTPProxyResponse with devices list or operation status

    Examples:
        # Register device
        POST /http-proxy {
            "action": "register",
            "device_name": "Router1",
            "device_ip": "10.1.1.1",
            "device_port": 443
        }

        # List devices
        POST /http-proxy {"action": "list"}

        # Unregister device
        POST /http-proxy {"action": "unregister", "device_name": "Router1"}

        # Then access: http://192.168.1.20:8022/http-proxy/10.1.1.1:443/
    """
    try:
        if request.action == "register":
            if not all([request.device_name, request.device_ip, request.device_port]):
                raise HTTPException(
                    status_code=400,
                    detail="device_name, device_ip, and device_port required for register"
                )

            # Get proxy host from environment or use localhost
            proxy_host = os.getenv("CONTROLLER_HOST", "localhost")
            proxy_url = f"http://{proxy_host}:8022/http-proxy/{request.device_ip}:{request.device_port}/"

            http_proxy_devices[request.device_name] = {
                "device_name": request.device_name,
                "device_ip": request.device_ip,
                "device_port": request.device_port,
                "proxy_url": proxy_url
            }

            return HTTPProxyResponse(
                success=True,
                action="register",
                message=f"Registered {request.device_name} at {proxy_url}"
            )

        elif request.action == "unregister":
            if not request.device_name:
                raise HTTPException(status_code=400, detail="device_name required for unregister")

            if request.device_name in http_proxy_devices:
                del http_proxy_devices[request.device_name]
                return HTTPProxyResponse(
                    success=True,
                    action="unregister",
                    message=f"Unregistered {request.device_name}"
                )
            else:
                raise HTTPException(status_code=404, detail=f"Device not found: {request.device_name}")

        elif request.action == "list":
            devices = [HTTPProxyDevice(**d) for d in http_proxy_devices.values()]

            return HTTPProxyResponse(
                success=True,
                action="list",
                devices=devices
            )

        elif request.action == "reload":
            return HTTPProxyResponse(
                success=False,
                action="reload",
                error="Nginx runs in a separate Compose service; manage reload through deployment orchestration",
            )

        else:
            raise HTTPException(status_code=400, detail=f"Unknown action: {request.action}")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[HTTP-PROXY] Error in {request.action}: {e}")
        return HTTPProxyResponse(
            success=False,
            action=request.action,
            error=str(e)
        )


# ============================================================================
# Traffic Widget Endpoints (v0.4.0)
# ============================================================================

@app.post("/api/widgets", response_model=WidgetResponse)
async def manage_widgets(request: WidgetRequest):
    """
    Manage traffic graph widgets (CRUD-style with action parameter)

    Widgets display real-time traffic statistics as mini bar charts
    embedded in GNS3 topology via the Drawing API.

    Actions:
        - create: Create widget for a link (requires link_id, project_id)
        - update: Update widget parameters (requires widget_id, supports inverse, chart_type, x, y)
        - delete: Delete widget by ID (requires widget_id)
        - list: List all widgets managed by this proxy
        - refresh: Force immediate update of all widgets

    Args:
        request: WidgetRequest with action and parameters

    Returns:
        WidgetResponse with widget info or operation status

    Examples:
        # Create widget for a link
        POST /api/widgets {
            "action": "create",
            "link_id": "abc-123",
            "project_id": "def-456"
        }

        # Update widget (change chart type or direction)
        POST /api/widgets {
            "action": "update",
            "widget_id": "widget-uuid",
            "inverse": true,
            "chart_type": "timeseries"
        }

        # List widgets
        POST /api/widgets {"action": "list"}

        # Delete widget
        POST /api/widgets {"action": "delete", "widget_id": "widget-uuid"}

        # Force refresh
        POST /api/widgets {"action": "refresh"}
    """
    if not widget_manager:
        raise HTTPException(
            status_code=503,
            detail="Widget manager not initialized"
        )

    try:
        if request.action == "create":
            if not request.link_id or not request.project_id:
                raise HTTPException(
                    status_code=400,
                    detail="link_id and project_id required for create"
                )

            widget = await widget_manager.create_widget(
                link_id=request.link_id,
                project_id=request.project_id,
                x=request.x,
                y=request.y,
                inverse=request.inverse if request.inverse is not None else False,
                chart_type=request.chart_type if request.chart_type else "bar",
            )

            return WidgetResponse(
                success=True,
                action="create",
                widget=widget_manager.public_widget(widget),
                message=f"Created widget for link {request.link_id}",
                warning=widget_manager.persistence_warning,
            )

        elif request.action == "update":
            if not request.widget_id:
                raise HTTPException(
                    status_code=400,
                    detail="widget_id required for update"
                )

            widget = await widget_manager.update_widget(
                widget_id=request.widget_id,
                inverse=request.inverse,  # None means "don't change"
                chart_type=request.chart_type,  # None means "don't change"
                x=request.x,
                y=request.y,
            )

            return WidgetResponse(
                success=True,
                action="update",
                widget=widget_manager.public_widget(widget),
                message=f"Updated widget {request.widget_id}",
                warning=widget_manager.persistence_warning,
            )

        elif request.action == "delete":
            if not request.widget_id:
                raise HTTPException(
                    status_code=400,
                    detail="widget_id required for delete"
                )

            widget = await widget_manager.delete_widget(request.widget_id)

            return WidgetResponse(
                success=True,
                action="delete",
                widget=widget_manager.public_widget(widget),
                message=f"Deleted widget {request.widget_id}",
                warning=widget_manager.persistence_warning,
            )

        elif request.action == "list":
            widgets = widget_manager.list_widgets()

            return WidgetResponse(
                success=True,
                action="list",
                widgets=[widget_manager.public_widget(widget) for widget in widgets],
                message=f"Found {len(widgets)} widgets"
            )

        elif request.action == "refresh":
            count = await widget_manager.refresh_widgets()

            return WidgetResponse(
                success=True,
                action="refresh",
                message=f"Refreshed {count} widgets",
                warning=widget_manager.persistence_warning,
            )

        else:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown action: {request.action}"
            )

    except WidgetAuthorizationError:
        raise HTTPException(status_code=403, detail="Project is outside the configured widget scope")
    except WidgetOperationError as e:
        return WidgetResponse(
            success=False,
            action=request.action,
            error=str(e),
            warning=widget_manager.persistence_warning,
        )
    except ValueError as e:
        return WidgetResponse(
            success=False,
            action=request.action,
            error=str(e)
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            "[WIDGET] Operation %s failed (%s)", request.action, type(e).__name__
        )
        return WidgetResponse(
            success=False,
            action=request.action,
            error="Widget operation failed; inspect proxy logs.",
            warning=widget_manager.persistence_warning,
        )


@app.get("/api/widgets", response_model=WidgetResponse)
async def get_widgets():
    """
    List all traffic widgets

    Returns:
        WidgetResponse with list of widgets
    """
    if not widget_manager:
        raise HTTPException(
            status_code=503,
            detail="Widget manager not initialized"
        )

    widgets = widget_manager.list_widgets()

    return WidgetResponse(
        success=True,
        action="list",
        widgets=[widget_manager.public_widget(widget) for widget in widgets],
        message=f"Found {len(widgets)} widgets"
    )


@app.get("/api/widgets/{widget_id}")
async def get_widget(widget_id: str):
    """
    Get specific widget details

    Returns:
        WidgetInfo for the requested widget
    """
    if not widget_manager:
        raise HTTPException(
            status_code=503,
            detail="Widget manager not initialized"
        )

    try:
        widget = widget_manager.get_widget(widget_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Widget ID is invalid") from None

    if not widget:
        raise HTTPException(
            status_code=404,
            detail="Widget not found"
        )

    return widget_manager.public_widget(widget)


@app.get("/api/bridges")
async def list_bridges():
    """
    List available Linux bridges with traffic statistics

    Returns:
        List of BridgeInfo with stats and widget status
    """
    if not widget_manager:
        raise HTTPException(
            status_code=503,
            detail="Widget manager not initialized"
        )

    bridges = await widget_manager.list_bridges()

    return {
        "success": True,
        "bridges": [b.model_dump() for b in bridges],
        "count": len(bridges)
    }


@app.get("/api/topology/{project_id}", response_model=TopologyInfo)
async def get_topology(project_id: str):
    """
    Get project topology for web UI

    Returns nodes, links, and active widgets for rendering.

    Returns:
        TopologyInfo with nodes, links, and widgets
    """
    if not widget_manager:
        raise HTTPException(
            status_code=503,
            detail="Widget manager not initialized"
        )

    try:
        topology = await widget_manager.get_topology(project_id)
        return topology
    except WidgetAuthorizationError:
        raise HTTPException(status_code=403, detail="Project is outside the configured widget scope")
    except ValueError:
        raise HTTPException(status_code=400, detail="Project ID is invalid")
    except Exception as e:
        logger.error("[TOPOLOGY] Request failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail="Failed to get topology"
        )


@app.get("/api/projects")
async def get_projects():
    """
    List GNS3 projects for web UI

    Returns:
        List of projects with id, name, status
    """
    if not widget_manager:
        raise HTTPException(
            status_code=503,
            detail="Widget manager not initialized"
        )

    try:
        projects = await widget_manager.get_projects()
        return {
            "success": True,
            "projects": projects,
            "count": len(projects)
        }
    except WidgetAuthorizationError:
        raise HTTPException(status_code=403, detail="Project is outside the configured widget scope")
    except Exception as e:
        logger.error("[PROJECTS] Request failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail="Failed to list projects"
        )


# ============================================================================
# Web UI
# ============================================================================

# Embedded widgets UI HTML (avoids file path issues in container)
WIDGETS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GNS3 Traffic Widgets</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #1a1a2e;
            color: #e0e0e0;
            padding: 20px;
            min-height: 100vh;
        }
        h1 { color: #00aaff; margin-bottom: 20px; font-size: 1.5rem; }
        h2 { color: #888; margin: 20px 0 10px; font-size: 1.1rem; }
        .container { max-width: 900px; margin: 0 auto; padding-bottom: 50px; }
        .project-selector {
            background: #252542;
            padding: 15px;
            border-radius: 8px;
            margin-bottom: 20px;
        }
        .project-selector select {
            width: 100%;
            padding: 10px;
            background: #1a1a2e;
            border: 1px solid #4a4a6a;
            color: #e0e0e0;
            border-radius: 4px;
            font-size: 14px;
        }
        .links-table {
            width: 100%;
            border-collapse: collapse;
            background: #252542;
            border-radius: 8px;
            overflow: hidden;
        }
        .links-table th {
            background: #1a1a2e;
            padding: 12px;
            text-align: left;
            color: #888;
            font-weight: 500;
        }
        .links-table td {
            padding: 10px 12px;
            border-top: 1px solid #3a3a5a;
        }
        .links-table tr:hover { background: #2a2a4a; }
        .link-nodes { font-size: 13px; }
        .node-name { color: #00ff88; font-weight: 500; }
        .port-info { color: #666; font-size: 11px; }
        .controls { display: flex; gap: 8px; align-items: center; }
        .inverse-toggle {
            display: flex;
            align-items: center;
            gap: 4px;
            cursor: pointer;
            font-size: 12px;
            color: #888;
        }
        .inverse-toggle input { width: 14px; height: 14px; cursor: pointer; }
        .inverse-toggle:hover { color: #ff8800; }
        .chart-select {
            padding: 4px 8px;
            background: #1a1a2e;
            border: 1px solid #4a4a6a;
            color: #e0e0e0;
            border-radius: 4px;
            font-size: 12px;
            cursor: pointer;
        }
        .chart-select:hover { border-color: #00aaff; }
        .btn {
            padding: 6px 12px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 12px;
            font-weight: 500;
            transition: all 0.2s;
        }
        .btn-create { background: #00aaff; color: #fff; }
        .btn-create:hover { background: #0088cc; }
        .btn-create:disabled { background: #4a4a6a; cursor: not-allowed; }
        .btn-delete { background: #ff4444; color: #fff; padding: 4px 8px; }
        .btn-delete:hover { background: #cc3333; }
        .btn-update { background: #ff8800; color: #fff; padding: 4px 8px; }
        .btn-update:hover { background: #cc6600; }
        .has-widget {
            display: inline-block;
            width: 8px;
            height: 8px;
            background: #00ff88;
            border-radius: 50%;
            margin-right: 6px;
        }
        .widgets-list {
            background: #252542;
            border-radius: 8px;
            padding: 15px;
            margin-top: 20px;
        }
        .widget-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px;
            border-bottom: 1px solid #3a3a5a;
        }
        .widget-item:last-child { border-bottom: none; }
        .widget-info { display: flex; gap: 15px; align-items: center; }
        .widget-link { color: #00ff88; font-weight: 500; }
        .widget-type { color: #00aaff; font-size: 12px; }
        .widget-inverse { color: #ff8800; font-size: 12px; }
        .status {
            position: fixed;
            bottom: 20px;
            right: 20px;
            padding: 12px 20px;
            border-radius: 6px;
            font-size: 13px;
            opacity: 0;
            transition: opacity 0.3s;
            z-index: 100;
        }
        .status.show { opacity: 1; }
        .status.success { background: #00aa44; color: #fff; }
        .status.error { background: #ff4444; color: #fff; }
        .loading { text-align: center; padding: 40px; color: #666; }
        .empty { text-align: center; padding: 30px; color: #666; font-style: italic; }
        .footer {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            background: #151528;
            padding: 8px 20px;
            font-size: 11px;
            color: #555;
            border-top: 1px solid #2a2a4a;
        }
        .footer-version { color: #00aaff; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Traffic Widget Manager</h1>
        <div class="project-selector">
            <select id="projectSelect" onchange="loadTopology()">
                <option value="">Select a project...</option>
            </select>
        </div>
        <h2>Available Links</h2>
        <div id="linksContainer"><div class="empty">Select a project to view links</div></div>
        <h2>Active Widgets</h2>
        <div id="widgetsContainer" class="widgets-list"><div class="empty">No active widgets</div></div>
    </div>
    <div id="status" class="status"></div>
    <div class="footer">GNS3 SSH Proxy <span id="version" class="footer-version">...</span></div>
    <script>
        const API_BASE = '';
        let currentProject = null;
        let topology = null;
        let widgets = [];

        async function loadProjects() {
            try {
                const resp = await fetch(`${API_BASE}/api/projects`);
                const data = await resp.json();
                const select = document.getElementById('projectSelect');
                select.innerHTML = '<option value="">Select a project...</option>';
                data.projects.sort((a, b) => {
                    if (a.status === 'opened' && b.status !== 'opened') return -1;
                    if (b.status === 'opened' && a.status !== 'opened') return 1;
                    return a.name.localeCompare(b.name);
                });
                data.projects.forEach(p => {
                    const opt = document.createElement('option');
                    opt.value = p.project_id;
                    opt.textContent = p.name + (p.status === 'opened' ? ' (open)' : '');
                    select.appendChild(opt);
                });
                const opened = data.projects.find(p => p.status === 'opened');
                if (opened) {
                    select.value = opened.project_id;
                    loadTopology();
                }
            } catch (err) {
                showStatus('Failed to load projects: ' + err.message, 'error');
            }
        }

        async function loadTopology() {
            const projectId = document.getElementById('projectSelect').value;
            if (!projectId) {
                document.getElementById('linksContainer').innerHTML = '<div class="empty">Select a project to view links</div>';
                return;
            }
            currentProject = projectId;
            document.getElementById('linksContainer').innerHTML = '<div class="loading">Loading...</div>';
            try {
                const [topoResp, widgetsResp] = await Promise.all([
                    fetch(`${API_BASE}/api/topology/${projectId}`),
                    fetch(`${API_BASE}/api/widgets`)
                ]);
                topology = await topoResp.json();
                const widgetsData = await widgetsResp.json();
                widgets = widgetsData.widgets || [];
                renderLinks();
                renderWidgets();
            } catch (err) {
                showStatus('Failed to load topology: ' + err.message, 'error');
            }
        }

        function getNodeName(nodeId) {
            const node = topology.nodes.find(n => n.node_id === nodeId);
            return node ? node.name : 'Unknown';
        }

        function getLinkWidget(linkId) {
            return widgets.find(w => w.link_id === linkId);
        }

        function renderLinks() {
            const container = document.getElementById('linksContainer');
            if (!topology.links || topology.links.length === 0) {
                container.innerHTML = '<div class="empty">No links in this project</div>';
                return;
            }
            let html = '<table class="links-table"><thead><tr><th>Link</th><th>Inverse</th><th>Type</th><th>Action</th></tr></thead><tbody>';
            topology.links.forEach(link => {
                const widget = getLinkWidget(link.link_id);
                const hasWidget = !!widget;
                const nodeA = link.nodes[0];
                const nodeB = link.nodes[1];
                const nameA = getNodeName(nodeA.node_id);
                const nameB = getNodeName(nodeB.node_id);
                html += `<tr data-link-id="${link.link_id}">
                    <td class="link-nodes">
                        ${hasWidget ? '<span class="has-widget"></span>' : ''}
                        <span class="node-name">${nameA}</span>
                        <span class="port-info">(${nodeA.adapter_number}/${nodeA.port_number})</span>
                        &rarr;
                        <span class="node-name">${nameB}</span>
                        <span class="port-info">(${nodeB.adapter_number}/${nodeB.port_number})</span>
                    </td>
                    <td>
                        <label class="inverse-toggle" title="Show from ${nameB}'s perspective">
                            <input type="checkbox" id="inv-${link.link_id}" ${widget?.inverse ? 'checked' : ''}>
                            <span>${nameB}</span>
                        </label>
                    </td>
                    <td>
                        <select class="chart-select" id="type-${link.link_id}">
                            <option value="bar" ${widget?.chart_type !== 'timeseries' ? 'selected' : ''}>Bar</option>
                            <option value="timeseries" ${widget?.chart_type === 'timeseries' ? 'selected' : ''}>Graph</option>
                        </select>
                    </td>
                    <td>
                        ${hasWidget ? `
                            <button class="btn btn-update" onclick="updateWidget('${widget.widget_id}', '${link.link_id}')">Update</button>
                            <button class="btn btn-delete" onclick="deleteWidget('${widget.widget_id}')">Delete</button>
                        ` : `
                            <button class="btn btn-create" onclick="createWidget('${link.link_id}')">Create</button>
                        `}
                    </td>
                </tr>`;
            });
            html += '</tbody></table>';
            container.innerHTML = html;
        }

        function renderWidgets() {
            const container = document.getElementById('widgetsContainer');
            const projectWidgets = widgets.filter(w => w.project_id === currentProject);
            if (projectWidgets.length === 0) {
                container.innerHTML = '<div class="empty">No active widgets in this project</div>';
                return;
            }
            let html = '';
            projectWidgets.forEach(w => {
                const link = topology.links.find(l => l.link_id === w.link_id);
                let linkDesc = w.link_id.substring(0, 8) + '...';
                if (link) {
                    const nameA = getNodeName(link.nodes[0].node_id);
                    const nameB = getNodeName(link.nodes[1].node_id);
                    linkDesc = `${nameA} - ${nameB}`;
                }
                html += `<div class="widget-item">
                    <div class="widget-info">
                        <span class="widget-link">${linkDesc}</span>
                        <span class="widget-type">${w.chart_type}</span>
                        ${w.inverse ? '<span class="widget-inverse">inverse</span>' : ''}
                    </div>
                    <div><button class="btn btn-delete" onclick="deleteWidget('${w.widget_id}')">Delete</button></div>
                </div>`;
            });
            container.innerHTML = html;
        }

        async function createWidget(linkId) {
            const inverse = document.getElementById(`inv-${linkId}`).checked;
            const chartType = document.getElementById(`type-${linkId}`).value;
            try {
                const resp = await fetch(`${API_BASE}/api/widgets`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'create', link_id: linkId, project_id: currentProject, inverse: inverse, chart_type: chartType })
                });
                const data = await resp.json();
                if (data.success) { showStatus('Widget created', 'success'); loadTopology(); }
                else { showStatus('Failed: ' + (data.error || 'Unknown error'), 'error'); }
            } catch (err) { showStatus('Error: ' + err.message, 'error'); }
        }

        async function updateWidget(widgetId, linkId) {
            const inverse = document.getElementById(`inv-${linkId}`).checked;
            const chartType = document.getElementById(`type-${linkId}`).value;
            try {
                const resp = await fetch(`${API_BASE}/api/widgets`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'update', widget_id: widgetId, inverse: inverse, chart_type: chartType })
                });
                const data = await resp.json();
                if (data.success) { showStatus('Widget updated', 'success'); loadTopology(); }
                else { showStatus('Failed: ' + (data.error || 'Unknown error'), 'error'); }
            } catch (err) { showStatus('Error: ' + err.message, 'error'); }
        }

        async function deleteWidget(widgetId) {
            if (!confirm('Delete this widget?')) return;
            try {
                const resp = await fetch(`${API_BASE}/api/widgets`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'delete', widget_id: widgetId })
                });
                const data = await resp.json();
                if (data.success) { showStatus('Widget deleted', 'success'); loadTopology(); }
                else { showStatus('Failed: ' + (data.error || 'Unknown error'), 'error'); }
            } catch (err) { showStatus('Error: ' + err.message, 'error'); }
        }

        function showStatus(message, type) {
            const el = document.getElementById('status');
            el.textContent = message;
            el.className = `status ${type} show`;
            setTimeout(() => el.classList.remove('show'), 3000);
        }

        async function loadVersion() {
            try {
                const resp = await fetch(`${API_BASE}/version`);
                const data = await resp.json();
                document.getElementById('version').textContent = 'v' + data.version;
            } catch (err) {
                document.getElementById('version').textContent = '?';
            }
        }

        loadVersion();
        loadProjects();
    </script>
</body>
</html>"""


@app.get("/widgets", response_class=HTMLResponse)
async def widgets_ui():
    """
    Traffic Widget Manager Web UI

    Access at: http://host:8022/widgets
    """
    return WIDGETS_HTML


# GNS3-managed proxy nodes have no Nginx sidecar. Preserve their static
# topology viewer from the authenticated FastAPI listener; Compose main keeps
# serving these assets through its separate Nginx service.
if PROXY_RUN_MODE == "lab" and STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")


# ============================================================================
# Main Entry Point
# ============================================================================

if __name__ == "__main__":
    import uvicorn

    host, port = (
        ("127.0.0.1", 8080) if PROXY_RUN_MODE == "main" else ("0.0.0.0", 8022)
    )
    uvicorn.run(
        "main:app",
        host=host,
        port=port,
        log_level="info"
    )
