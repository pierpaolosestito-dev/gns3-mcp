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
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Path as ApiPath, Query, Request, WebSocket
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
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
    DisconnectResponse,
    ErrorResponse,
    HistoryResponse,
    HTTPClientRequest,
    HTTPClientResponse,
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
    MAX_SFTP_UPLOAD_BYTES,
    MAX_ACTIVE_SFTP_UPLOADS,
    SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS,
)
from .session_manager import (
    SSHActiveJobLimitError,
    SSHFileTransferError,
    SSHRegexFilterError,
    SSHSessionBusyError,
    SSHSessionConfigMismatchError,
    SSHSessionLimitError,
    SSHSessionManager,
    SSHProxyShuttingDownError,
)
from .session_identity import make_session_identity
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
        await session_manager.cleanup_sessions(
            keep_nodes=[], clean_all=True, all_scopes=True
        )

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
    lifespan=lifespan,
    # The generated Swagger UI uses inline scripts that the proxy CSP blocks.
    # Keep the authenticated OpenAPI JSON endpoint, but do not serve a broken UI.
    docs_url=None,
    redoc_url=None,
)


class SSHRequestBodyLimitMiddleware:
    """Bound full and chunked request bodies before Pydantic parses SSH inputs."""

    def __init__(
        self,
        app,
        max_bytes: int = MAX_SSH_REQUEST_BODY_BYTES,
        upload_max_bytes: int = MAX_SFTP_UPLOAD_BYTES,
    ):
        self.app = app
        self.max_bytes = max_bytes
        self.upload_max_bytes = upload_max_bytes
        self.upload_semaphore = asyncio.Semaphore(MAX_ACTIVE_SFTP_UPLOADS)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path != "/ssh" and not path.startswith("/ssh/"):
            await self.app(scope, receive, send)
            return

        is_sftp_upload = path == "/ssh/file-upload"
        body_limit = self.upload_max_bytes if is_sftp_upload else self.max_bytes

        content_lengths = [
            value for key, value in scope.get("headers", [])
            if key.lower() == b"content-length"
        ]
        if is_sftp_upload and len(content_lengths) > 1:
            response = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length."})
            await response(scope, receive, send)
            return
        raw_length = content_lengths[0] if content_lengths else b""
        if is_sftp_upload and raw_length and not raw_length.isdigit():
            response = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length."})
            await response(scope, receive, send)
            return
        if raw_length.isdigit() and (
            len(raw_length) > 20 or int(raw_length) > body_limit
        ):
            response = JSONResponse(
                status_code=413,
                content={"detail": "Request body exceeds the configured SSH request limit."},
            )
            await response(scope, receive, send)
            return

        received_bytes = 0
        upload_deadline = asyncio.get_running_loop().time() + 60.0

        async def limited_receive():
            nonlocal received_bytes
            if is_sftp_upload:
                remaining = upload_deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                message = await asyncio.wait_for(receive(), timeout=remaining)
            else:
                message = await receive()
            if message.get("type") == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > body_limit:
                    raise HTTPException(
                        status_code=413,
                        detail="Request body exceeds the configured SSH request limit.",
                    )
            return message

        async def run_application():
            try:
                await self.app(scope, limited_receive, send)
            except asyncio.TimeoutError:
                response = JSONResponse(
                    status_code=408,
                    content={"detail": "SSH file upload request body timed out."},
                )
                await response(scope, receive, send)

        if is_sftp_upload:
            try:
                await asyncio.wait_for(
                    self.upload_semaphore.acquire(),
                    timeout=max(0.001, upload_deadline - asyncio.get_running_loop().time()),
                )
            except asyncio.TimeoutError:
                response = JSONResponse(
                    status_code=503,
                    content={"detail": "SSH file upload capacity is busy."},
                )
                await response(scope, receive, send)
                return
            try:
                await run_application()
            finally:
                self.upload_semaphore.release()
        else:
            await run_application()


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


def _is_cross_origin_browser_write(request: Request) -> bool:
    """Reject browser-originated mutations from another origin/site."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return False

    fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if fetch_site and fetch_site not in {"same-origin", "none"}:
        return True

    origin = request.headers.get("origin")
    if not origin:
        # MCP and other server-to-server clients do not send browser metadata.
        return False

    try:
        origin_parts = urlsplit(origin)
        expected_scheme = (
            request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
            or request.url.scheme.lower()
        )
        expected_authority = request.headers.get("host", "").strip().lower()
        if (
            origin_parts.scheme.lower() not in {"http", "https"}
            or origin_parts.scheme.lower() != expected_scheme
            or origin_parts.netloc.lower() != expected_authority
            or origin_parts.username is not None
            or origin_parts.password is not None
            or origin_parts.path not in {"", "/"}
            or origin_parts.query
            or origin_parts.fragment
        ):
            return True
    except (TypeError, ValueError):
        return True
    return False


@app.middleware("http")
async def require_proxy_authentication(request: Request, call_next):
    """Protect every FastAPI route except the minimal public health check."""
    public_health_probe = request.url.path == "/health" and request.method in {"GET", "HEAD"}
    if not public_health_probe and not _has_valid_proxy_credentials(request):
        response = JSONResponse(
            status_code=401,
            content={"detail": "Proxy authentication required"},
            headers={"WWW-Authenticate": 'Basic realm="GNS3 SSH Proxy"'},
        )
    elif _is_cross_origin_browser_write(request):
        response = JSONResponse(
            status_code=403,
            content={"detail": "Cross-origin browser mutation is not allowed"},
        )
    else:
        response = await call_next(request)

    # Main mode is behind Nginx, which applies the same policy to both FastAPI
    # and static responses. Lab mode has no Nginx sidecar, so FastAPI supplies
    # headers itself. Device UI relay responses keep their own CSP.
    if PROXY_RUN_MODE == "lab":
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if not request.url.path.startswith("/http-proxy/"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; base-uri 'self'; object-src 'none'; "
                "frame-ancestors 'none'; form-action 'self'; "
                "script-src 'self' https://d3js.org; script-src-attr 'none'; "
                "style-src 'self' 'unsafe-inline'; style-src-elem 'self'; "
                "style-src-attr 'unsafe-inline'; img-src 'self' data:; "
                "font-src 'self' data:; connect-src 'self'",
            )
    return response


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
async def configure_ssh(
    request: ConfigureSSHRequest,
    project_id: UUID | None = Query(default=None),
):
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
            node_name=make_session_identity(project_id, request.node_name),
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
            project_id=str(project_id) if project_id else None,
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
async def send_command(
    request: SendCommandRequest,
    project_id: UUID | None = Query(default=None),
):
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
    session_identity = make_session_identity(project_id, request.node_name)
    if not session_manager.has_session(session_identity):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {request.node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    try:
        result = await session_manager.send_command_adaptive(
            node_name=session_identity,
            command=request.command,
            wait_timeout=request.wait_timeout,
            expect_string=request.expect_string,
            read_timeout=request.read_timeout,
            strip_prompt=request.strip_prompt,
            strip_command=request.strip_command
        )

        result["node_name"] = request.node_name
        result["project_id"] = str(project_id) if project_id else None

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
async def send_config_set(
    request: SendConfigSetRequest,
    project_id: UUID | None = Query(default=None),
):
    """
    Send configuration commands

    Creates Job immediately, uses adaptive async pattern.

    Returns:
        CommandResponse with job_id and output
    """
    session_identity = make_session_identity(project_id, request.node_name)
    if not session_manager.has_session(session_identity):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {request.node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    try:
        result = await session_manager.send_config_set_adaptive(
            node_name=session_identity,
            config_commands=request.config_commands,
            wait_timeout=request.wait_timeout,
            exit_config_mode=request.exit_config_mode
        )

        result["node_name"] = request.node_name
        result["project_id"] = str(project_id) if project_id else None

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
async def read_buffer(
    request: ReadBufferRequest,
    project_id: UUID | None = Query(default=None),
):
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
    session_identity = make_session_identity(project_id, request.node_name)
    if not session_manager.has_session(session_identity):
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
            session_identity,
            request.mode,
            request.pages,
            pattern=request.pattern,
            case_insensitive=request.case_insensitive,
            invert=request.invert,
            before=request.before,
            after=request.after,
            context=request.context
        )
        session_info = session_manager.get_session_info(session_identity)

        return BufferResponse(
            node_name=request.node_name,
            project_id=str(project_id) if project_id else None,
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
    project_id: UUID | None = Query(default=None),
):
    """
    List command history in execution order

    Returns:
        HistoryResponse with job summaries

    Query Parameters:
    - limit: Max number of jobs to return (default: 50, max: 100)
    - search: Filter by command text (case-insensitive)
    """
    session_identity = make_session_identity(project_id, node_name)
    if not session_manager.has_session(session_identity):
        raise HTTPException(
            status_code=404,
            detail=ErrorResponse(
                error=f"No SSH session for {node_name}",
                details="Call POST /ssh/configure first"
            ).model_dump()
        )

    try:
        jobs = session_manager.get_history(session_identity, limit, search)
        session_info = session_manager.get_session_info(session_identity)

        return HistoryResponse(
            node_name=node_name,
            project_id=str(project_id) if project_id else None,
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
        project_id=job.project_id,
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
    project_id: UUID | None = Query(default=None),
):
    """
    Get scoped status and optionally the command output.

    Returns:
        Job status by default; output and error only with include_output=true.
    """
    try:
        session_identity = make_session_identity(project_id, node_name)
        job = session_manager.get_job(session_identity, job_id)
        if not job or job.node_name != node_name or job.project_id != (str(project_id) if project_id else None):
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
async def get_status(
    node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS),
    project_id: UUID | None = Query(default=None),
):
    """
    Check SSH session status

    Returns:
        SessionStatusResponse with connection info
    """
    session_identity = make_session_identity(project_id, node_name)
    if not session_manager.has_session(session_identity):
        # Return disconnected status
        return SessionStatusResponse(
            connected=False,
            node_name=node_name,
            project_id=str(project_id) if project_id else None,
            session_id=None,
            device_type=None,
            host=None,
            buffer_size=0,
            total_commands=0,
            created_at=None,
            persist=False
        )

    try:
        session_info = session_manager.get_session_info(session_identity)

        return SessionStatusResponse(
            connected=True,
            node_name=session_info.node_name,
            project_id=session_info.project_id,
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


@app.post("/ssh/file-upload")
async def upload_file_via_sftp(request: Request):
    """Upload one bounded, new basename into an exact Linux SSH session's SFTP directory."""
    def required_header(name: str, maximum_chars: int) -> str:
        values = request.headers.getlist(name)
        if len(values) != 1:
            raise HTTPException(status_code=400, detail={"error_code": "invalid_headers"})
        value = values[0]
        if not value or len(value) > maximum_chars or any(ord(char) < 32 for char in value):
            raise HTTPException(status_code=400, detail={"error_code": "invalid_headers"})
        return value

    project_id_text = required_header("x-ssh-project-id", 36)
    encoded_node_name = required_header(
        "x-ssh-node-name-b64", ((MAX_NODE_NAME_CHARS * 4 + 2) // 3) * 4
    )
    expected_session_id = required_header("x-ssh-session-id", 36)
    filename = required_header("x-ssh-file-name", 128)
    content_types = request.headers.getlist("content-type")
    content_type = (
        content_types[0].split(";", 1)[0].strip().lower()
        if len(content_types) == 1
        else ""
    )
    if content_type != "application/octet-stream":
        raise HTTPException(
            status_code=415,
            detail={"error_code": "application_octet_stream_required"},
        )

    try:
        project_id = UUID(project_id_text)
        session_uuid = UUID(expected_session_id)
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=400, detail={"error_code": "invalid_identity"}) from None
    if str(project_id) != project_id_text or str(session_uuid) != expected_session_id:
        raise HTTPException(status_code=400, detail={"error_code": "invalid_identity"})
    try:
        node_name = base64.b64decode(
            encoded_node_name.encode("ascii"), altchars=b"-_", validate=True
        ).decode("utf-8")
    except (UnicodeDecodeError, ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail={"error_code": "invalid_identity"}) from None
    if (
        not node_name
        or len(node_name) > MAX_NODE_NAME_CHARS
        or any(ord(char) < 32 or ord(char) == 127 for char in node_name)
    ):
        raise HTTPException(status_code=400, detail={"error_code": "invalid_identity"})

    content_lengths = request.headers.getlist("content-length")
    if len(content_lengths) > 1:
        raise HTTPException(status_code=400, detail={"error_code": "invalid_content_length"})
    raw_content_length = content_lengths[0] if content_lengths else None
    if raw_content_length is not None:
        if not raw_content_length.isdigit() or len(raw_content_length) > 20:
            raise HTTPException(status_code=400, detail={"error_code": "invalid_content_length"})
        if int(raw_content_length) > MAX_SFTP_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail={"error_code": "upload_limit_exceeded"})

    try:
        content = await request.body()
    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=408,
            detail={"error_code": "request_body_timeout"},
        ) from None
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("SFTP request body read failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=400, detail={"error_code": "request_body_unavailable"}) from None
    if len(content) > MAX_SFTP_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail={"error_code": "upload_limit_exceeded"})
    if raw_content_length is not None and int(raw_content_length) != len(content):
        raise HTTPException(status_code=400, detail={"error_code": "content_length_mismatch"})

    try:
        result = await session_manager.upload_file_via_sftp(
            make_session_identity(project_id, node_name),
            expected_session_id=expected_session_id,
            filename=filename,
            content=content,
        )
        return {
            **result,
            "project_id": str(project_id),
            "node_name": node_name,
            "session_id": expected_session_id,
        }
    except SSHFileTransferError as exc:
        status_by_code = {
            "invalid_filename": 400,
            "upload_limit_exceeded": 413,
            "session_not_found": 404,
            "session_identity_changed": 409,
            "device_type_unsupported": 409,
            "session_not_connected": 409,
            "sftp_unavailable": 409,
            "remote_directory_unverified": 409,
            "target_exists": 409,
            "verification_failed": 502,
            "operation_timed_out": 504,
            "transfer_failed": 502,
            "outcome_uncertain": 502,
        }
        code = exc.error_code if exc.error_code in status_by_code else "transfer_failed"
        raise HTTPException(status_code=status_by_code[code], detail={"error_code": code}) from None
    except SSHSessionBusyError as exc:
        raise HTTPException(
            status_code=409,
            detail={"error_code": exc.error_code},
        ) from None
    except SSHProxyShuttingDownError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error_code": exc.error_code},
        ) from None
    except Exception as exc:
        logger.error("SFTP upload route failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=502, detail={"error_code": "transfer_failed"}) from None


@app.get("/ssh/sessions", response_model=list[SessionStatusResponse])
async def list_ssh_sessions(project_id: UUID | None = Query(default=None)):
    """List active sessions without refreshing their inactivity TTL."""
    try:
        expected_project_id = str(project_id) if project_id else None
        return [
            SessionStatusResponse(
                connected=True,
                node_name=session.node_name,
                project_id=session.project_id,
                session_id=session.session_id,
                device_type=session.device_type,
                host=session.host,
                buffer_size=len(session.buffer.encode("utf-8", errors="replace")),
                total_commands=len(session.jobs),
                created_at=session.created_at,
                persist=False,
            )
            for session in session_manager.list_session_infos()
            if project_id is None or session.project_id == expected_project_id
        ]
    except Exception as e:
        logger.error("SSH session list failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="Session list failed",
                details="The proxy could not list active SSH sessions.",
            ).model_dump(),
        ) from None


@app.delete("/ssh/session/{node_name}", response_model=DisconnectResponse)
async def disconnect_ssh_session(
    node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS),
    project_id: UUID | None = Query(default=None),
):
    """Disconnect one exact session; an absent session is an idempotent success."""
    try:
        session_identity = make_session_identity(project_id, node_name)
        disconnected = await session_manager.disconnect_session(session_identity)
        return DisconnectResponse(
            node_name=node_name,
            project_id=str(project_id) if project_id else None,
            status="disconnected" if disconnected else "already_disconnected",
        )
    except SSHSessionBusyError as e:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "SSH session busy",
                "error_code": e.error_code,
                "details": "A command/configuration job is still running for this SSH session.",
            },
        ) from None
    except Exception as e:
        logger.error("SSH session disconnect failed (%s)", type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail=ErrorResponse(
                error="SSH disconnect failed",
                details="The proxy could not disconnect the requested session.",
            ).model_dump(),
        ) from None


@app.get(
    "/ssh/job/{node_name}/{job_id}",
    response_model=JobStatusResponse,
    response_model_exclude_none=True,
)
async def get_job_status(
    node_name: str = ApiPath(..., min_length=1, max_length=MAX_NODE_NAME_CHARS),
    job_id: str = ApiPath(..., min_length=36, max_length=36),
    include_output: bool = Query(default=False),
    project_id: UUID | None = Query(default=None),
):
    """
    Check a job only within the requested node's SSH session.

    Returns:
        Job status by default; output and error only with include_output=true.
    """
    try:
        session_identity = make_session_identity(project_id, node_name)
        job = session_manager.get_job(session_identity, job_id)
        if not job or job.node_name != node_name or job.project_id != (str(project_id) if project_id else None):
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
async def cleanup_sessions(
    request: CleanupRequest,
    project_id: UUID | None = Query(default=None),
):
    """
    Clean orphaned/all SSH sessions

    Useful when project changes (different IP addresses on same node names).

    Returns:
        CleanupResponse with cleaned, kept, and busy nodes
    """
    try:
        cleaned, kept, busy = await session_manager.cleanup_sessions(
            keep_nodes=request.keep_nodes,
            clean_all=request.clean_all,
            project_id=str(project_id) if project_id else None,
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
        - available: bool - Whether the configured proxy inventory endpoint is available
        - inventory_complete: bool - Whether configured sources prove this is the full proxy set
        - discovery_mode: str - host_only, static, isolated_helper, static_and_helper, or unavailable
        - proxies: list - Discovered lab proxies
        - count: int - Number of proxies found
        - tftp_enabled: bool | None - TFTP UDP runtime status (unknown from this service)
        - tftp_port: int - TFTP server port (69)
        - tftp_root: str - TFTP directory path
        - http_proxy_enabled: bool | None - Nginx runtime status (unknown from this service)

    Example response:
        {
            "available": true,
            "inventory_complete": true,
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
            "service_status_note": "Nginx and UDP TFTP run in separate Compose services; inspect Compose health/profile state."
        }

    Notes:
        - Static URLs are validated here and checked against the MCP-side
          SSH_PROXY_ALLOWED_HOSTS policy before credentials are sent.
        - With no registered lab proxies and no required helper, mode is host_only;
          the host proxy is still a complete, usable target.
        - Proxy IDs are persistent GNS3 node UUIDs (survive container recreation).
    """
    try:
        proxies = await proxy_discovery.discover_proxies() if proxy_discovery else []
        registry_available = bool(proxy_discovery and proxy_discovery.registry_available)
        inventory_complete = bool(proxy_discovery and proxy_discovery.inventory_complete)
        discovery_mode = proxy_discovery.discovery_mode if proxy_discovery else "unavailable"

        return {
            "available": registry_available,
            "inventory_complete": inventory_complete,
            "discovery_mode": discovery_mode,
            "proxies": [p.to_dict() for p in proxies],
            "count": len(proxies),
            "message": (
                None
                if inventory_complete
                else "The proxy registry is unavailable or its required discovery snapshot is stale."
            ),
            "tftp_enabled": None,
            "tftp_port": 69,
            "tftp_root": str(TFTP_ROOT),
            "http_proxy_enabled": None,
            "service_status_note": (
                "Nginx and UDP TFTP run in separate Compose services; their process state "
                "is not observable from the FastAPI container. Use Compose health/profile state."
            )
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

# Serve the static widgets page from the same asset directory as the main UI.

@app.get("/widgets")
async def widgets_ui():
    """
    Traffic Widget Manager Web UI

    Access at: http://host:8022/widgets
    """
    return FileResponse(STATIC_DIR / "widgets.html", media_type="text/html")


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
