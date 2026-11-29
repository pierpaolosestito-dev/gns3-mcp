"""
SSH Session Manager with Dual Storage

Manages Netmiko SSH connections with two storage systems:
1. Continuous buffer - Real-time stream of all output (like console)
2. Command history - Per-command jobs with individual outputs and metadata

Handles connection lifecycle, error detection, and adaptive async execution.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import posixpath
import re
import regex
import secrets
import socket
import stat
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from netmiko import ConnectHandler
from paramiko import SFTPClient
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
    SSHException
)

from .models import (
    Job,
    JobSummary,
    SSHDeviceConfig,
    SSHConnectionError,
    SessionInfo
)
from .ssh_limits import (
    MAX_ACTIVE_SSH_JOBS,
    MAX_BUFFER_RESPONSE_BYTES,
    MAX_BUFFER_SIZE as CONFIGURED_MAX_BUFFER_SIZE,
    MAX_EXPECT_PATTERN_CHARS,
    MAX_HISTORY_JOBS as CONFIGURED_MAX_HISTORY_JOBS,
    MAX_JOB_OUTPUT_BYTES,
    MAX_SSH_SESSIONS,
    MAX_SESSION_JOB_OUTPUT_BYTES,
    MAX_REGEX_INPUT_BYTES,
    MAX_SFTP_UPLOAD_BYTES,
    MAX_ACTIVE_SFTP_UPLOADS,
    OUTPUT_TRUNCATION_MARKER,
    REGEX_TIME_BUDGET_SECONDS,
    SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS,
    SSH_SESSION_SWEEP_INTERVAL_SECONDS,
    SFTP_OPERATION_TIMEOUT_SECONDS,
    TRIM_BUFFER_SIZE as CONFIGURED_TRIM_BUFFER_SIZE,
    truncate_utf8,
    utf8_size,
)
from .session_identity import SessionIdentity, make_session_identity, split_session_identity

logger = logging.getLogger(__name__)


class SSHSessionBusyError(RuntimeError):
    """Raised when a session already has a Netmiko operation in flight."""

    error_code = "SSH_SESSION_BUSY"


class SSHSessionConfigMismatchError(RuntimeError):
    """Raised when a node name is already bound to a different SSH target/config."""

    error_code = "SSH_SESSION_CONFIG_MISMATCH"


class SSHSessionLimitError(RuntimeError):
    """Raised when the proxy has reached its configured live-session quota."""

    error_code = "SSH_SESSION_LIMIT"


class SSHActiveJobLimitError(RuntimeError):
    """Raised when the proxy has reached its configured active-job quota."""

    error_code = "SSH_ACTIVE_JOB_LIMIT"


class SSHProxyShuttingDownError(RuntimeError):
    """Raised when new session/job work is attempted during application shutdown."""

    error_code = "SSH_PROXY_SHUTTING_DOWN"


class SSHRegexFilterError(ValueError):
    """A bounded, caller-supplied buffer filter could not be safely completed."""


class SSHFileTransferError(RuntimeError):
    """A bounded SFTP upload failed with a safe, non-sensitive error code."""

    def __init__(self, error_code: str):
        super().__init__(error_code)
        self.error_code = error_code


# ============================================================================
# SSH Error Detection and Mapping
# ============================================================================

def classify_ssh_error(exception: Exception) -> SSHConnectionError:
    """
    Classify SSH connection errors and provide helpful suggestions

    Emphasizes using console tools to configure SSH access first.
    """
    error_str = str(exception)

    # Authentication failures
    if isinstance(exception, NetmikoAuthenticationException):
        return SSHConnectionError(
            error_type="authentication_failed",
            error="SSH authentication failed",
            details="The connection was rejected by the SSH endpoint.",
            suggestion=(
                "SSH authentication failed. Verify that the authorized guest account was "
                "provisioned out of band and that the MCP server-side secret reference is current. "
                "Do not pass passwords through prompts, console commands, or project docs."
            )
        )

    # Connection refused (SSH not enabled)
    if "Connection refused" in error_str or "Errno 10061" in error_str:
        return SSHConnectionError(
            error_type="connection_refused",
            error="SSH connection refused",
            details="The SSH endpoint refused the connection.",
            suggestion=(
                "SSH server not running on device. "
                "Use console tools to enable SSH:\n"
                "1. send_console('NodeName', 'configure terminal\\n')\n"
                "2. send_console('NodeName', 'crypto key generate rsa modulus 2048\\n')\n"
                "3. send_console('NodeName', 'ip ssh version 2\\n')\n"
                "4. send_console('NodeName', 'line vty 0 4\\n')\n"
                "5. send_console('NodeName', 'transport input ssh\\n')\n"
                "Then retry SSH connection."
            )
        )

    # Timeout errors
    if isinstance(exception, NetmikoTimeoutException):
        return SSHConnectionError(
            error_type="timeout",
            error="SSH connection timeout",
            details="The SSH connection deadline expired.",
            suggestion=(
                "Connection timed out. Possible causes:\n"
                "1. Wrong IP address - verify with: list_nodes()\n"
                "2. Network unreachable - check GNS3 lab is running\n"
                "3. Firewall blocking port 22\n"
                "4. Device is booting - wait and retry"
            )
        )

    # Host unreachable
    if "No route to host" in error_str or "Host unreachable" in error_str:
        return SSHConnectionError(
            error_type="host_unreachable",
            error="Host unreachable",
            details="The SSH endpoint was not reachable from the proxy.",
            suggestion=(
                "Network unreachable. Check:\n"
                "1. GNS3 project is open: open_project('ProjectName')\n"
                "2. Node is started: set_node('NodeName', action='start')\n"
                "3. IP address is correct: list_nodes() to verify\n"
                "4. Network connectivity from GNS3 host"
            )
        )

    # Unknown error
    return SSHConnectionError(
        error_type="unknown",
        error="SSH connection failed",
        details="The proxy could not establish the SSH connection. Inspect protected proxy diagnostics.",
        suggestion=(
            "Unexpected error. Check:\n"
            "1. Device type is correct (cisco_ios, juniper, arista_eos, etc.)\n"
            "2. SSH is configured on device (use console tools)\n"
            "3. GNS3 lab is running and node is started\n"
            "Raw connection diagnostics are intentionally omitted from the response."
        )
    )


def _safe_operation_error(exception: Exception, operation: str) -> str:
    """Classify an exception without returning its message or embedded command."""
    message = str(exception).lower()
    if "socket is closed" in message or "socket error" in message:
        return "SSH connection closed; the session is no longer usable."
    if "timed out" in message or "timeout" in message:
        return f"SSH {operation} timed out."
    return f"SSH {operation} failed ({type(exception).__name__})."


# ============================================================================
# SSH Session Manager
# ============================================================================

class SSHSessionManager:
    """
    Manages SSH sessions with dual storage architecture

    Storage System 1: Continuous Buffer
    - All command outputs combined in chronological order
    - 10MB max, trim to 5MB when exceeded
    - Supports diff mode (track read position)

    Storage System 2: Command History
    - Every command creates a Job record (even synchronous)
    - Jobs persist until session cleanup
    - Searchable by command text
    - Ordered by sequence_number

    Session Management (v0.1.6):
    - Configurable TTL with automatic expiry detection (v0.27.0: default 4 hours)
    - Activity tracking - updates on every operation
    - Health checks - detects stale/closed connections
    - Auto-cleanup on socket errors
    """

    SESSION_TTL = 4 * 60 * 60  # 4 hours in seconds (v0.27.0, changed from 30 minutes)
    _SENSITIVE_FIELD_RE = re.compile(
        r"(?i)\b(username|password|passwd|secret|token|api[_ -]?key|community|authorization)\b"
        r"(\s*(?:[:=]\s*|\s+))(?:\d+\s+)?(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
    )

    def __init__(self):
        self.max_buffer_size_bytes = CONFIGURED_MAX_BUFFER_SIZE
        self.trim_buffer_size_bytes = CONFIGURED_TRIM_BUFFER_SIZE
        self.max_history_jobs = CONFIGURED_MAX_HISTORY_JOBS
        self.max_session_job_output_bytes = MAX_SESSION_JOB_OUTPUT_BYTES
        self.sessions: Dict[SessionIdentity, SessionInfo] = {}
        self.connections: Dict[SessionIdentity, ConnectHandler] = {}  # Netmiko connections
        # References to the active connection's known secrets, used only to redact
        # output. SessionInfo intentionally contains no guest credentials.
        self._redaction_secrets: Dict[SessionIdentity, Tuple[str, ...]] = {}
        self._target_operation_locks: Dict[SessionIdentity, asyncio.Lock] = {}
        self._target_lock_users: Dict[SessionIdentity, int] = {}
        self._target_lock_guard = asyncio.Lock()
        self._active_jobs: Dict[SessionIdentity, asyncio.Task] = {}
        self.max_sessions = MAX_SSH_SESSIONS
        self.max_active_jobs = MAX_ACTIVE_SSH_JOBS
        self.session_sweep_interval_seconds = SSH_SESSION_SWEEP_INTERVAL_SECONDS
        self._session_slot_reservations = 0
        self._session_quota_lock = asyncio.Lock()
        self._active_job_slot_reservations = 0
        self._active_job_quota_lock = asyncio.Lock()
        self._accepting_work = True
        self._shutdown_event = asyncio.Event()
        self._session_creation_tasks: set[asyncio.Task] = set()
        self._sftp_upload_semaphore = asyncio.Semaphore(MAX_ACTIVE_SFTP_UPLOADS)
        self._session_config_fingerprints: Dict[SessionIdentity, str] = {}
        self._session_fingerprint_key = secrets.token_bytes(32)

    def _discard_job_output(self, session: SessionInfo, job: Job, *, mark_evicted: bool) -> None:
        """Release retained text while preserving the job's operational metadata."""
        retained_bytes = utf8_size(job.output)
        if retained_bytes:
            session.job_output_bytes = max(0, session.job_output_bytes - retained_bytes)
            job.output = ""
            if mark_evicted:
                job.output_evicted = True
                job.output_truncated = True

    def _retain_job_output(
        self,
        session: SessionInfo,
        job: Job,
        output: str,
        was_truncated: bool,
    ) -> None:
        """Retain bounded job text under the configured per-session UTF-8 byte budget."""
        self._discard_job_output(session, job, mark_evicted=False)
        output_size = utf8_size(output)

        while session.job_output_bytes + output_size > self.max_session_job_output_bytes:
            oldest_completed = next(
                (
                    candidate
                    for candidate in session.jobs
                    if candidate.job_id != job.job_id
                    and candidate.status != "running"
                    and candidate.output
                ),
                None,
            )
            if oldest_completed is None:
                # This should be unreachable with a >= per-job cap, but keep the
                # invariant even if internal state is inconsistent.
                job.output = ""
                job.output_evicted = bool(output)
                job.output_truncated = job.output_truncated or was_truncated or bool(output)
                logger.warning("SSH job output omitted for %s to preserve session retention cap", job.node_name)
                return
            self._discard_job_output(session, oldest_completed, mark_evicted=True)

        job.output = output
        job.output_truncated = job.output_truncated or was_truncated
        job.output_evicted = False
        session.job_output_bytes += output_size

    def _register_job(self, session: SessionInfo, job: Job) -> None:
        """Add a job and prune only completed history entries when over its count limit."""
        session.jobs.append(job)
        session.sequence_counter += 1
        while len(session.jobs) > self.max_history_jobs:
            oldest_completed = next(
                (candidate for candidate in session.jobs if candidate.status != "running"),
                None,
            )
            if oldest_completed is None:
                # Never erase an in-flight job to satisfy a history count setting.
                break
            self._discard_job_output(session, oldest_completed, mark_evicted=False)
            session.jobs.remove(oldest_completed)

    def _session_config_fingerprint(
        self,
        device_config: SSHDeviceConfig,
        session_timeout: int,
    ) -> str:
        """Return a process-keyed digest without retaining a serialized secret copy."""
        canonical_config = json.dumps(
            {
                "schema": "ssh-session-config-v1",
                "device": device_config.model_dump(mode="json"),
                "session_timeout": session_timeout,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(self._session_fingerprint_key, canonical_config, hashlib.sha256).hexdigest()

    async def _run_netmiko_blocking(
        self,
        operation: Callable[..., Any],
        *args,
        cancel_cleanup: Optional[Callable[[Any], Any]] = None,
        **kwargs,
    ) -> Any:
        """Keep the asyncio caller alive until a blocking Netmiko call has stopped.

        Cancelling ``asyncio.to_thread`` does not stop its worker thread. Shielding
        the worker prevents a cancelled task from releasing the per-target lock
        while Netmiko is still using the connection. A newly-created connection
        can provide ``cancel_cleanup`` so it is closed if its caller is cancelled.
        """
        worker = asyncio.create_task(asyncio.to_thread(operation, *args, **kwargs))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            result = None
            result_available = False
            while not worker.done():
                try:
                    await asyncio.shield(worker)
                except asyncio.CancelledError:
                    # Repeated cancellation must not let the caller release its
                    # per-target lock while the Netmiko thread is still running.
                    continue
                except Exception:
                    # The worker is done; observe the exception below.
                    break
            if worker.done() and not worker.cancelled():
                try:
                    result = worker.result()
                    result_available = True
                except Exception:
                    # Observe the worker exception before propagating cancellation.
                    pass

            if cancel_cleanup is not None and result_available:
                cleanup = asyncio.create_task(asyncio.to_thread(cancel_cleanup, result))
                while not cleanup.done():
                    try:
                        await asyncio.shield(cleanup)
                    except asyncio.CancelledError:
                        # A second cancellation must not release the target lock
                        # while cleanup still uses the new connection.
                        continue
                    except Exception:
                        # Cleanup completed with an error; observe it below.
                        break
                try:
                    cleanup.result()
                except Exception as exc:
                    logger.warning("Cancelled Netmiko connection cleanup failed (%s)", type(exc).__name__)
            raise

    @asynccontextmanager
    async def _target_operation_lock(self, node_name: SessionIdentity):
        """Serialize one target while allowing independent nodes to operate concurrently."""
        async with self._target_lock_guard:
            lock = self._target_operation_locks.get(node_name)
            if lock is None:
                lock = asyncio.Lock()
                self._target_operation_locks[node_name] = lock
            self._target_lock_users[node_name] = self._target_lock_users.get(node_name, 0) + 1

        acquired = False
        try:
            await lock.acquire()
            acquired = True
            yield
        finally:
            if acquired:
                lock.release()
            async with self._target_lock_guard:
                users = self._target_lock_users.get(node_name, 0) - 1
                if users <= 0:
                    self._target_lock_users.pop(node_name, None)
                    if node_name not in self.sessions and node_name not in self._active_jobs:
                        self._target_operation_locks.pop(node_name, None)
                else:
                    self._target_lock_users[node_name] = users

    def _active_job_for(self, node_name: SessionIdentity) -> Optional[asyncio.Task]:
        # Completed tasks are removed by their done callback after the Job has
        # been reconciled. Treat the brief done-but-callback-pending window as
        # busy instead of admitting another operation against stale job state.
        return self._active_jobs.get(node_name)

    async def _reserve_session_slot(self) -> None:
        async with self._session_quota_lock:
            if not self._accepting_work:
                raise SSHProxyShuttingDownError("The SSH proxy is shutting down.")
            if len(self.sessions) + self._session_slot_reservations >= self.max_sessions:
                raise SSHSessionLimitError("The SSH proxy session limit has been reached.")
            self._session_slot_reservations += 1

    def _release_session_slot(self) -> None:
        self._session_slot_reservations = max(0, self._session_slot_reservations - 1)

    async def _reserve_active_job_slot(self) -> None:
        async with self._active_job_quota_lock:
            if not self._accepting_work:
                raise SSHProxyShuttingDownError("The SSH proxy is shutting down.")
            if len(self._active_jobs) + self._active_job_slot_reservations >= self.max_active_jobs:
                raise SSHActiveJobLimitError("The SSH proxy active-job limit has been reached.")
            self._active_job_slot_reservations += 1

    def _release_active_job_slot(self) -> None:
        self._active_job_slot_reservations = max(0, self._active_job_slot_reservations - 1)

    async def _start_job_task(
        self,
        session: SessionInfo,
        job: Job,
        operation_factory: Callable[[], Any],
    ) -> asyncio.Task:
        """Reserve one global active-job slot before publishing a job or task."""
        await self._reserve_active_job_slot()
        task: Optional[asyncio.Task] = None
        operation = None
        try:
            operation = operation_factory()
            task = asyncio.create_task(operation)
            self._register_job(session, job)
            self._track_active_job(
                make_session_identity(job.project_id, job.node_name),
                job.job_id,
                task,
            )
            return task
        except BaseException:
            if task is not None and not task.done():
                task.cancel()
            elif operation is not None:
                close = getattr(operation, "close", None)
                if close is not None:
                    close()
            raise
        finally:
            self._release_active_job_slot()

    def _track_active_job(self, node_name: SessionIdentity, job_id: str, task: asyncio.Task) -> None:
        self._active_jobs[node_name] = task

        def _finished(completed_task: asyncio.Task) -> None:
            cancelled = False
            failed = False
            try:
                failed = completed_task.exception() is not None
            except asyncio.CancelledError:
                cancelled = True

            session = self.sessions.get(node_name)
            job = next(
                (item for item in session.jobs if item.job_id == job_id),
                None,
            ) if session is not None else None
            if job is not None and job.status == "running":
                job.status = "failed"
                if cancelled:
                    job.error = "SSH job was interrupted; device-side outcome is uncertain."
                elif failed:
                    job.error = "SSH job failed unexpectedly; device-side outcome is uncertain."
                else:
                    job.error = "SSH job ended without a terminal result; device-side outcome is uncertain."
                job.completed_at = datetime.now(timezone.utc)
                job.execution_time = (job.completed_at - job.started_at).total_seconds()

            if session is not None:
                self._update_activity(node_name)

            if self._active_jobs.get(node_name) is completed_task:
                self._active_jobs.pop(node_name, None)
            if (
                self._target_lock_users.get(node_name, 0) == 0
                and node_name not in self.sessions
                and node_name not in self._active_jobs
            ):
                self._target_operation_locks.pop(node_name, None)
                self._target_lock_users.pop(node_name, None)

        task.add_done_callback(_finished)

    def redact_sensitive_text(self, node_name: SessionIdentity, value: str) -> str:
        """Remove configured secret literals and common credential assignments."""
        redacted = value
        for secret in self._redaction_secrets.get(node_name, ()):
            if secret:
                redacted = redacted.replace(secret, "[REDACTED]")
        return self._SENSITIVE_FIELD_RE.sub(
            lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", redacted
        )

    # ========================================================================
    # Session Lifecycle
    # ========================================================================

    async def create_session(
        self,
        node_name: SessionIdentity,
        device_config: SSHDeviceConfig,
        force_recreate: bool,
        session_timeout: int = 14400
    ) -> Tuple[str, Optional[SSHConnectionError]]:
        creation_task = asyncio.current_task()
        if not self._accepting_work:
            raise SSHProxyShuttingDownError("The SSH proxy is shutting down.")
        if creation_task is not None:
            self._session_creation_tasks.add(creation_task)
        try:
            async with self._target_operation_lock(node_name):
                if not self._accepting_work:
                    raise SSHProxyShuttingDownError("The SSH proxy is shutting down.")
                if self._active_job_for(node_name) is not None:
                    raise SSHSessionBusyError(
                        "A command/configuration job is still running for this SSH session."
                    )
                return await self._create_session_locked(
                    node_name,
                    device_config,
                    force_recreate,
                    session_timeout,
                )
        finally:
            if creation_task is not None:
                self._session_creation_tasks.discard(creation_task)

    async def _create_session_locked(
        self,
        node_name: SessionIdentity,
        device_config: SSHDeviceConfig,
        force_recreate: bool,
        session_timeout: int = 14400
    ) -> Tuple[str, Optional[SSHConnectionError]]:
        """
        Create or recreate SSH session

        Args:
            session_timeout: Session timeout in seconds (default: 4 hours = 14400)

        Returns:
            (session_id, error) - error is None if successful
        """
        requested_fingerprint = self._session_config_fingerprint(device_config, session_timeout)

        # Check existing session (v0.1.6: health check + TTL)
        if node_name in self.sessions:
            existing_fingerprint = self._session_config_fingerprints.get(node_name)
            same_configuration = (
                existing_fingerprint is not None
                and hmac.compare_digest(existing_fingerprint, requested_fingerprint)
            )
            if not same_configuration and not force_recreate:
                raise SSHSessionConfigMismatchError(
                    "This node name is already bound to a different SSH configuration; explicit recreation is required."
                )
            if force_recreate:
                logger.info(f"Force recreate requested for {node_name}")
                await self._disconnect_session_locked(node_name)
            else:
                # Check if session is expired (per-session TTL)
                if self._is_session_expired(node_name):
                    logger.info(f"Session expired for {node_name}, recreating")
                    await self._disconnect_session_locked(node_name)
                # Check if connection is still alive (health check)
                elif not await self._is_session_healthy(node_name):
                    logger.warning(f"Session unhealthy for {node_name}, recreating")
                    await self._disconnect_session_locked(node_name)
                else:
                    # Session healthy and not expired - reuse it
                    session = self.sessions[node_name]
                    # Update activity on reuse
                    self._update_activity(node_name)
                    logger.info(f"Session already exists for {node_name}, returning existing (healthy)")
                    return session.session_id, None

        # Reserve before connecting so concurrent requests on different nodes cannot
        # exceed the proxy-wide session quota.
        await self._reserve_session_slot()
        try:
            # Create Netmiko connection
            try:
                logger.info(f"Connecting to {node_name} ({device_config.host})")

                # Convert to Netmiko dict
                netmiko_params = device_config.model_dump()

                # Use asyncio to run blocking Netmiko connection in thread
                connection = await self._run_netmiko_blocking(
                    ConnectHandler,
                    cancel_cleanup=lambda created_connection: created_connection.disconnect(),
                    **netmiko_params,
                )

                logger.info(f"SSH connection established: {node_name}")

            except (NetmikoAuthenticationException, NetmikoTimeoutException, SSHException) as e:
                logger.warning("SSH connection failed for %s (%s)", node_name, type(e).__name__)
                error = classify_ssh_error(e)
                return "", error

            except Exception as e:
                logger.error("Unexpected SSH connection failure for %s (%s)", node_name, type(e).__name__)
                error = classify_ssh_error(e)
                return "", error
        finally:
            self._release_session_slot()

        if not self._accepting_work:
            try:
                await self._run_netmiko_blocking(connection.disconnect)
            except Exception as exc:
                logger.warning("Shutdown connection cleanup failed (%s)", type(exc).__name__)
            raise SSHProxyShuttingDownError("The SSH proxy is shutting down.")

        # Create session
        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        session = SessionInfo(
            session_id=session_id,
            node_name=split_session_identity(node_name)[1],
            project_id=split_session_identity(node_name)[0],
            device_type=device_config.device_type,
            host=device_config.host,
            created_at=now,
            last_activity=now,  # Initialize activity timestamp (v0.1.6)
            session_timeout=session_timeout,  # Per-session timeout (v0.27.0)
            buffer="",
            buffer_read_pos=0,
            jobs=[],
            sequence_counter=0
        )

        self.sessions[node_name] = session
        self.connections[node_name] = connection
        self._redaction_secrets[node_name] = tuple(
            value
            for value in (device_config.username, device_config.password, device_config.secret)
            if value
        )
        self._session_config_fingerprints[node_name] = requested_fingerprint

        logger.info(f"Session created: {node_name} ({session_id})")
        return session_id, None

    async def disconnect_session(self, node_name: SessionIdentity) -> bool:
        """Disconnect and cleanup session"""
        async with self._target_operation_lock(node_name):
            if self._active_job_for(node_name) is not None:
                raise SSHSessionBusyError(
                    "A command/configuration job is still running for this SSH session."
                )
            return await self._disconnect_session_locked(node_name)

    @asynccontextmanager
    async def _bounded_sftp_upload_semaphore(self, deadline: float):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SSHFileTransferError("operation_timed_out")
        try:
            await asyncio.wait_for(self._sftp_upload_semaphore.acquire(), timeout=remaining)
        except asyncio.TimeoutError:
            raise SSHFileTransferError("operation_timed_out") from None
        try:
            yield
        finally:
            self._sftp_upload_semaphore.release()

    @asynccontextmanager
    async def _bounded_sftp_target_lock(
        self, node_identity: SessionIdentity, deadline: float
    ):
        lock_context = self._target_operation_lock(node_identity)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SSHFileTransferError("operation_timed_out")
        try:
            await asyncio.wait_for(lock_context.__aenter__(), timeout=remaining)
        except asyncio.TimeoutError:
            raise SSHFileTransferError("operation_timed_out") from None
        try:
            yield
        finally:
            await lock_context.__aexit__(None, None, None)

    async def upload_file_via_sftp(
        self,
        node_identity: SessionIdentity,
        *,
        expected_session_id: str,
        filename: str,
        content: bytes,
    ) -> Dict[str, Any]:
        """Upload one new basename into an exact Linux SSH session directory."""
        if (
            not isinstance(filename, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", filename)
            or ".." in filename
        ):
            raise SSHFileTransferError("invalid_filename")
        if not isinstance(content, bytes) or len(content) > MAX_SFTP_UPLOAD_BYTES:
            raise SSHFileTransferError("upload_limit_exceeded")

        operation_deadline = time.monotonic() + SFTP_OPERATION_TIMEOUT_SECONDS
        async with self._bounded_sftp_upload_semaphore(operation_deadline):
            async with self._bounded_sftp_target_lock(node_identity, operation_deadline):
                session = self.sessions.get(node_identity)
                connection = self.connections.get(node_identity)
                if session is None or connection is None:
                    raise SSHFileTransferError("session_not_found")
                if (
                    session.session_id != expected_session_id
                    or session.project_id != split_session_identity(node_identity)[0]
                    or session.node_name != split_session_identity(node_identity)[1]
                ):
                    raise SSHFileTransferError("session_identity_changed")
                if session.device_type != "linux":
                    raise SSHFileTransferError("device_type_unsupported")
                if self._active_job_for(node_identity) is not None:
                    raise SSHSessionBusyError(
                        "A command/configuration job is still running for this SSH session."
                    )
                if not self._accepting_work:
                    raise SSHProxyShuttingDownError("The SSH proxy is shutting down.")
                self._update_activity(node_identity)

                expected_sha256 = hashlib.sha256(content).hexdigest()

                def transfer() -> Dict[str, Any]:
                    sftp = None
                    sftp_channel = None
                    temporary_path: str | None = None
                    temporary_created = False
                    published = False
                    rename_attempted = False
                    deadline = operation_deadline

                    def set_io_timeout() -> None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise SSHFileTransferError(
                                "outcome_uncertain"
                                if rename_attempted or published
                                else "operation_timed_out"
                            )
                        sftp_channel.settimeout(min(SFTP_OPERATION_TIMEOUT_SECONDS, remaining))

                    try:
                        shell_channel = getattr(connection, "remote_conn", None)
                        transport = getattr(shell_channel, "transport", None)
                        if transport is None or not transport.is_active():
                            raise SSHFileTransferError("session_not_connected")
                        try:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise SSHFileTransferError("operation_timed_out")
                            sftp_channel = transport.open_session(
                                timeout=min(SFTP_OPERATION_TIMEOUT_SECONDS, remaining)
                            )
                            sftp_channel.settimeout(min(SFTP_OPERATION_TIMEOUT_SECONDS, remaining))
                            sftp_channel.invoke_subsystem("sftp")
                            sftp = SFTPClient(sftp_channel)
                        except SSHFileTransferError:
                            raise
                        except Exception:
                            raise SSHFileTransferError("sftp_unavailable") from None

                        set_io_timeout()
                        session_directory = sftp.normalize(".")
                        if (
                            not isinstance(session_directory, str)
                            or len(session_directory) > 1024
                            or not session_directory.startswith("/")
                            or "\\" in session_directory
                            or any(
                                ord(char) < 32 or ord(char) == 127
                                for char in session_directory
                            )
                        ):
                            raise SSHFileTransferError("remote_directory_unverified")
                        session_directory = posixpath.normpath(session_directory)
                        if session_directory in {"/", "//"} or ".." in session_directory.split("/"):
                            raise SSHFileTransferError("remote_directory_unverified")
                        directory_stat = sftp.lstat(session_directory)
                        if not stat.S_ISDIR(directory_stat.st_mode):
                            raise SSHFileTransferError("remote_directory_unverified")

                        # Use a single relative basename for all file operations. The
                        # SFTP server resolves it against this session's working directory.
                        destination_path = filename
                        try:
                            set_io_timeout()
                            sftp.lstat(destination_path)
                        except FileNotFoundError:
                            pass
                        else:
                            raise SSHFileTransferError("target_exists")

                        temporary_name = f".gns3-mcp-upload-{secrets.token_hex(12)}.part"
                        temporary_path = temporary_name
                        set_io_timeout()
                        with sftp.open(temporary_path, "wx", bufsize=0) as remote_file:
                            temporary_created = True
                            # Keep configuration content private before any bytes are written.
                            set_io_timeout()
                            sftp.chmod(temporary_path, 0o600)
                            for offset in range(0, len(content), 64 * 1024):
                                set_io_timeout()
                                remote_file.write(content[offset : offset + 64 * 1024])

                        set_io_timeout()
                        temporary_stat = sftp.lstat(temporary_path)
                        if (
                            not stat.S_ISREG(temporary_stat.st_mode)
                            or temporary_stat.st_size != len(content)
                            or temporary_stat.st_size > MAX_SFTP_UPLOAD_BYTES
                        ):
                            raise SSHFileTransferError("verification_failed")

                        remote_digest = hashlib.sha256()
                        read_bytes = 0
                        set_io_timeout()
                        with sftp.open(temporary_path, "r") as remote_file:
                            while True:
                                set_io_timeout()
                                chunk = remote_file.read(64 * 1024)
                                if not chunk:
                                    break
                                read_bytes += len(chunk)
                                if read_bytes > MAX_SFTP_UPLOAD_BYTES:
                                    raise SSHFileTransferError("verification_failed")
                                remote_digest.update(chunk)
                        if read_bytes != len(content) or remote_digest.hexdigest() != expected_sha256:
                            raise SSHFileTransferError("verification_failed")

                        try:
                            # Standard SFTP rename must fail when the destination exists.
                            set_io_timeout()
                            rename_attempted = True
                            sftp.rename(temporary_path, destination_path)
                        except Exception:
                            destination_exists = None
                            temporary_still_exists = None
                            try:
                                set_io_timeout()
                                sftp.lstat(destination_path)
                                destination_exists = True
                            except FileNotFoundError:
                                destination_exists = False
                            except Exception:
                                pass
                            try:
                                set_io_timeout()
                                sftp.lstat(temporary_path)
                                temporary_still_exists = True
                            except FileNotFoundError:
                                temporary_still_exists = False
                            except Exception:
                                pass
                            if destination_exists and temporary_still_exists:
                                raise SSHFileTransferError("target_exists") from None
                            raise SSHFileTransferError("outcome_uncertain") from None
                        published = True

                        set_io_timeout()
                        final_stat = sftp.lstat(destination_path)
                        if (
                            not stat.S_ISREG(final_stat.st_mode)
                            or final_stat.st_size != len(content)
                        ):
                            raise SSHFileTransferError("outcome_uncertain")
                        final_digest = hashlib.sha256()
                        final_read_bytes = 0
                        set_io_timeout()
                        with sftp.open(destination_path, "r") as final_file:
                            while True:
                                set_io_timeout()
                                chunk = final_file.read(64 * 1024)
                                if not chunk:
                                    break
                                final_read_bytes += len(chunk)
                                if final_read_bytes > MAX_SFTP_UPLOAD_BYTES:
                                    raise SSHFileTransferError("outcome_uncertain")
                                final_digest.update(chunk)
                        if (
                            final_read_bytes != len(content)
                            or final_digest.hexdigest() != expected_sha256
                        ):
                            raise SSHFileTransferError("outcome_uncertain")
                        return {
                            "status": "uploaded",
                            "filename": filename,
                            "size_bytes": len(content),
                            "sha256": expected_sha256,
                            "remote_scope": "sftp_session_directory",
                        }
                    except SSHFileTransferError:
                        raise
                    except (socket.timeout, TimeoutError):
                        raise SSHFileTransferError(
                            "outcome_uncertain" if rename_attempted else "operation_timed_out"
                        ) from None
                    except Exception:
                        if published:
                            raise SSHFileTransferError("outcome_uncertain") from None
                        raise SSHFileTransferError("transfer_failed") from None
                    finally:
                        if sftp is not None:
                            if temporary_created and temporary_path is not None and not published:
                                try:
                                    set_io_timeout()
                                    sftp.remove(temporary_path)
                                except Exception:
                                    pass
                            try:
                                sftp.close()
                            except Exception:
                                pass
                        elif sftp_channel is not None:
                            try:
                                sftp_channel.close()
                            except Exception:
                                pass

                try:
                    return await self._run_netmiko_blocking(transfer)
                except SSHFileTransferError:
                    raise
                except Exception:
                    logger.warning("SFTP upload failed for %s", node_identity)
                    raise SSHFileTransferError("transfer_failed") from None

    async def _disconnect_session_locked(self, node_name: SessionIdentity) -> bool:
        """Disconnect a session while the caller holds its per-target operation lock."""
        if node_name not in self.sessions:
            self._redaction_secrets.pop(node_name, None)
            self._session_config_fingerprints.pop(node_name, None)
            return False

        # Close Netmiko connection
        if node_name in self.connections:
            connection = self.connections[node_name]
            try:
                await self._run_netmiko_blocking(connection.disconnect)
            except asyncio.CancelledError:
                # The worker has finished (the helper waits for it), so do not
                # leave a disconnected or indeterminate connection reusable.
                self.connections.pop(node_name, None)
                self.sessions.pop(node_name, None)
                self._redaction_secrets.pop(node_name, None)
                self._session_config_fingerprints.pop(node_name, None)
                raise
            del self.connections[node_name]
            logger.info(f"SSH connection closed: {node_name}")

        # Remove session
        del self.sessions[node_name]
        self._redaction_secrets.pop(node_name, None)
        self._session_config_fingerprints.pop(node_name, None)
        logger.info(f"Session removed: {node_name}")
        return True

    def has_session(self, node_name: SessionIdentity) -> bool:
        """Check if session exists"""
        return node_name in self.sessions

    def list_session_infos(self) -> list[SessionInfo]:
        """Return a stable session snapshot without renewing any session TTL."""
        return sorted(self.sessions.values(), key=lambda session: (session.project_id or "", session.node_name))

    def get_session_info(self, node_name: SessionIdentity) -> Optional[SessionInfo]:
        """Get session info (or None)"""
        session = self.sessions.get(node_name)
        if session is not None:
            self._update_activity(node_name)
        return session

    # ========================================================================
    # Session Health and Activity Tracking (v0.1.6)
    # ========================================================================

    def _update_activity(self, node_name: SessionIdentity) -> None:
        """Update last_activity timestamp for session"""
        if node_name in self.sessions:
            self.sessions[node_name].last_activity = datetime.now(timezone.utc)

    def _is_session_expired(self, node_name: SessionIdentity) -> bool:
        """Check if session has exceeded its TTL (v0.27.0: per-session timeout)"""
        if node_name not in self.sessions:
            return True

        session = self.sessions[node_name]
        age = (datetime.now(timezone.utc) - session.last_activity).total_seconds()
        return age > session.session_timeout  # Use per-session timeout (v0.27.0)

    async def evict_expired_sessions(self) -> tuple[list[str], list[str]]:
        """Close idle sessions whose per-session TTL has elapsed; retain busy sessions."""
        evicted: list[str] = []
        busy: list[str] = []

        for node_name in list(self.sessions):
            try:
                async with self._target_operation_lock(node_name):
                    if node_name not in self.sessions or not self._is_session_expired(node_name):
                        continue
                    if self._active_job_for(node_name) is not None:
                        busy.append(node_name)
                        continue
                    if await self._disconnect_session_locked(node_name):
                        evicted.append(node_name)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Expired SSH session eviction failed (%s)", type(exc).__name__)

        if evicted or busy:
            logger.info("SSH TTL sweep: evicted=%s, busy=%s", len(evicted), len(busy))
        return evicted, busy

    async def run_session_ttl_sweeper(self) -> None:
        """Periodically evict expired sessions until cooperative shutdown is requested."""
        while self._accepting_work:
            try:
                await asyncio.wait_for(
                    self._shutdown_event.wait(),
                    timeout=self.session_sweep_interval_seconds,
                )
            except asyncio.TimeoutError:
                pass
            if not self._accepting_work:
                return
            try:
                await self.evict_expired_sessions()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("SSH TTL sweep failed (%s)", type(exc).__name__)

    def begin_shutdown(self) -> None:
        """Stop admitting new connection/job work and wake the TTL sweeper."""
        self._accepting_work = False
        self._shutdown_event.set()

    async def drain_active_work(
        self,
        timeout_seconds: int = SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS,
        *,
        additional_tasks: Tuple[Optional[asyncio.Task], ...] = (),
    ) -> Dict[str, int]:
        """Wait up to a deadline without cancelling Netmiko or lifecycle tasks."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds

        def pending_by_kind() -> tuple[set[asyncio.Task], set[asyncio.Task], set[asyncio.Task]]:
            jobs = {task for task in self._active_jobs.values() if task is not None and not task.done()}
            creations = {task for task in self._session_creation_tasks if not task.done()}
            background = {
                task for task in additional_tasks
                if task is not None and not task.done()
            }
            return jobs, creations, background

        while True:
            # Run completion callbacks before taking another snapshot. They mark
            # jobs terminal and release their entry from _active_jobs.
            await asyncio.sleep(0)
            jobs, creations, background = pending_by_kind()
            pending = jobs | creations | background
            if not pending:
                return {"jobs": 0, "session_creations": 0, "background_tasks": 0}

            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            await asyncio.wait(pending, timeout=remaining, return_when=asyncio.ALL_COMPLETED)

        # Give task-finalizers/done callbacks one event-loop turn, then report
        # only work that is still genuinely running. Never cancel the remainder.
        await asyncio.sleep(0)
        jobs, creations, background = pending_by_kind()
        return {
            "jobs": len(jobs),
            "session_creations": len(creations),
            "background_tasks": len(background),
        }

    async def _is_session_healthy(self, node_name: SessionIdentity) -> bool:
        """
        Check if SSH session is still alive

        Uses lightweight test to verify connection without full command execution.
        Returns False if socket closed or connection dead.

        Approach:
        1. Try Netmiko is_alive() method if available (Netmiko 4.0+)
        2. Fallback: Send empty command with short timeout (lightweight test)

        Returns:
            True if connection is healthy, False if dead/closed
        """
        if node_name not in self.connections:
            return False

        connection = self.connections[node_name]

        try:
            # Method 1: Try Netmiko is_alive() if available (Netmiko 4.0+)
            if hasattr(connection, 'is_alive'):
                is_alive = await self._run_netmiko_blocking(connection.is_alive)
                if not is_alive:
                    logger.warning(f"Health check failed for {node_name}: is_alive() returned False")
                return is_alive

            # Method 2: Fallback - send empty command (very lightweight)
            # This will fail quickly if socket is closed
            await self._run_netmiko_blocking(
                connection.send_command,
                "",
                expect_string=r".*",
                read_timeout=2
            )
            return True

        except Exception as e:
            # Any exception = connection dead
            logger.warning("SSH health check failed for %s (%s)", node_name, type(e).__name__)
            return False

    # ========================================================================
    # Command Execution (Adaptive Async)
    # ========================================================================

    async def send_command_adaptive(
        self,
        node_name: SessionIdentity,
        command: str,
        wait_timeout: int,
        **netmiko_kwargs
    ) -> Dict:
        """
        Execute command with adaptive async pattern

        Creates Job immediately, polls for wait_timeout seconds.
        Returns output if completes, else returns job_id for polling.
        """
        async with self._target_operation_lock(node_name):
            if self._active_job_for(node_name) is not None:
                raise SSHSessionBusyError(
                    "A command/configuration job is already running for this SSH session."
                )
            if node_name not in self.sessions or node_name not in self.connections:
                raise ValueError(f"No session for {node_name}")

            session = self.sessions[node_name]
            self._update_activity(node_name)

            # Reserve the job before releasing the target lock. Any concurrent
            # command, configure, disconnect, or cleanup request now sees it.
            job = Job(
                job_id=str(uuid.uuid4()),
                node_name=split_session_identity(node_name)[1],
                project_id=split_session_identity(node_name)[0],
                command=self.redact_sensitive_text(node_name, command),
                output="",
                status="running",
                error=None,
                started_at=datetime.now(timezone.utc),
                completed_at=None,
                execution_time=None,
                sequence_number=session.sequence_counter
            )
            task = await self._start_job_task(
                session,
                job,
                lambda: self._run_netmiko_command(node_name, job.job_id, command, netmiko_kwargs),
            )

        # Poll for wait_timeout seconds
        for i in range(wait_timeout):
            await asyncio.sleep(1)
            if task.done():
                # Command completed - get result and recalculate timing
                try:
                    output = task.result()
                    # Job object updated by background task - recalculate execution time
                    if job.completed_at and job.started_at:
                        job.execution_time = (job.completed_at - job.started_at).total_seconds()

                    return {
                        "completed": True,
                        "job_id": job.job_id,
                        "output": output,
                        "output_truncated": job.output_truncated,
                        "execution_time": job.execution_time,
                        "started_at": job.started_at,
                        "completed_at": job.completed_at
                    }
                except Exception as e:
                    # Command failed or timed out
                    error_msg = job.error or "SSH command failed."
                    logger.warning("SSH command failed for %s (%s)", node_name, type(e).__name__)

                    # Detect error type and provide helpful message (v0.1.6)
                    if "connection closed" in error_msg.lower():
                        error_code = "SSH_DISCONNECTED"
                        suggested_action = (
                            "Session was stale and has been removed. Reconnect with a server-mounted guest secret reference."
                        )
                    elif "timed out" in error_msg.lower() or "timeout" in error_msg.lower():
                        error_code = "TIMEOUT"
                        suggested_action = "Command timed out. Increase read_timeout or check device responsiveness."
                    else:
                        error_code = "COMMAND_FAILED"
                        suggested_action = "Check command syntax and device state."

                    # Calculate execution time for failed command
                    completed_at = datetime.now(timezone.utc)
                    exec_time = (completed_at - job.started_at).total_seconds()

                    return {
                        "completed": False,  # Mark as failed
                        "job_id": job.job_id,
                        "output": job.output if job.output else "",  # Include any partial output
                        "output_truncated": job.output_truncated,
                        "execution_time": exec_time,
                        "started_at": job.started_at,
                        "completed_at": completed_at,
                        "error": error_msg,
                        "error_code": error_code,
                        "suggested_action": suggested_action
                    }

        # Still running - return job_id for polling
        return {
            "completed": False,
            "job_id": job.job_id,
            "message": f"Command running. Poll GET /ssh/job/{node_name}/{job.job_id} for status.",
            "started_at": job.started_at
        }

    async def _run_netmiko_command(
        self,
        node_name: SessionIdentity,
        job_id: str,
        command: str,
        netmiko_kwargs: Dict,
    ) -> str:
        async with self._target_operation_lock(node_name):
            return await self._execute_netmiko_command(
                node_name,
                job_id,
                command,
                netmiko_kwargs,
            )

    async def _execute_netmiko_command(
        self,
        node_name: SessionIdentity,
        job_id: str,
        command: str,
        netmiko_kwargs: Dict
    ) -> str:
        """Execute Netmiko command and update job"""
        session = self.sessions[node_name]
        connection = self.connections[node_name]

        # Find job
        job = next((j for j in session.jobs if j.job_id == job_id), None)
        if not job:
            raise ValueError(f"Job {job_id} not found")

        try:
            # Ensure proper defaults for Netmiko send_command
            # Add delay_factor for more reliable output capture on slow devices
            if 'delay_factor' not in netmiko_kwargs:
                netmiko_kwargs['delay_factor'] = 4  # Increased for Alpine/doas commands

            # Execute command (blocking, run in thread)
            output = await self._run_netmiko_blocking(
                connection.send_command,
                command,
                **netmiko_kwargs
            )
            output = self.redact_sensitive_text(node_name, output)
            output, was_truncated = truncate_utf8(output, MAX_JOB_OUTPUT_BYTES)

            # Log output size for debugging
            logger.info("Command output size: %s UTF-8 bytes", utf8_size(output))

            # Retain output under both the per-job cap and the session aggregate cap.
            self._retain_job_output(session, job, output, was_truncated)
            job.status = "completed"
            job.completed_at = datetime.now(timezone.utc)
            job.execution_time = (job.completed_at - job.started_at).total_seconds()

            # Append to buffer
            await self._append_to_buffer(node_name, output)

            logger.info("SSH command completed for %s in %.2fs", node_name, job.execution_time)
            return output

        except asyncio.CancelledError:
            job.status = "failed"
            job.error = "SSH command interrupted after dispatch; device-side outcome is uncertain."
            job.completed_at = datetime.now(timezone.utc)
            job.execution_time = (job.completed_at - job.started_at).total_seconds()
            raise
        except Exception as e:
            error_str = str(e)

            # Detect socket closure and cleanup stale session (v0.1.6)
            if "Socket is closed" in error_str or "Socket error" in error_str:
                logger.warning("Stale SSH session for %s; cleaning up", node_name)

                # Mark job as failed
                job.status = "failed"
                job.error = "SSH connection closed - session was stale"
                job.completed_at = datetime.now(timezone.utc)
                job.execution_time = (job.completed_at - job.started_at).total_seconds()

                # Cleanup stale session (removes from self.sessions and self.connections)
                await self._disconnect_session_locked(node_name)

                # Raise informative error
                raise RuntimeError(
                    "SSH connection closed; the session was removed. Reconnect through an approved credential-safe process."
                ) from None

            # Other errors - just mark job as failed
            job.status = "failed"
            job.error = _safe_operation_error(e, "command")
            job.completed_at = datetime.now(timezone.utc)
            job.execution_time = (job.completed_at - job.started_at).total_seconds()

            logger.warning("SSH command failed for %s (%s)", node_name, type(e).__name__)
            raise RuntimeError(job.error) from None

    # ========================================================================
    # Config Commands
    # ========================================================================

    async def send_config_set_adaptive(
        self,
        node_name: SessionIdentity,
        config_commands: list,
        wait_timeout: int,
        exit_config_mode: bool
    ) -> Dict:
        """Execute config commands with adaptive async"""
        async with self._target_operation_lock(node_name):
            if self._active_job_for(node_name) is not None:
                raise SSHSessionBusyError(
                    "A command/configuration job is already running for this SSH session."
                )
            if node_name not in self.sessions or node_name not in self.connections:
                raise ValueError(f"No session for {node_name}")

            session = self.sessions[node_name]
            self._update_activity(node_name)
            command_str = "\n".join(config_commands)
            job = Job(
                job_id=str(uuid.uuid4()),
                node_name=split_session_identity(node_name)[1],
                project_id=split_session_identity(node_name)[0],
                command=f"config_set: {self.redact_sensitive_text(node_name, command_str[:100])}...",
                output="",
                status="running",
                error=None,
                started_at=datetime.now(timezone.utc),
                completed_at=None,
                execution_time=None,
                sequence_number=session.sequence_counter
            )

            task = await self._start_job_task(
                session,
                job,
                lambda: self._run_config_set(node_name, job.job_id, config_commands, exit_config_mode),
            )

        # Poll for wait_timeout seconds
        for i in range(wait_timeout):
            await asyncio.sleep(1)
            if task.done():
                # Command completed - get result and recalculate timing
                try:
                    output = task.result()
                    # Job object updated by background task - recalculate execution time
                    if job.completed_at and job.started_at:
                        job.execution_time = (job.completed_at - job.started_at).total_seconds()

                    return {
                        "completed": True,
                        "job_id": job.job_id,
                        "output": output,
                        "output_truncated": job.output_truncated,
                        "execution_time": job.execution_time,
                        "started_at": job.started_at,
                        "completed_at": job.completed_at
                    }
                except Exception as e:
                    # Config command failed or timed out
                    error_msg = job.error or "SSH configuration failed."
                    logger.warning("SSH configuration failed for %s (%s)", node_name, type(e).__name__)

                    # Detect error type and provide helpful message (v0.1.6)
                    if "connection closed" in error_msg.lower():
                        error_code = "SSH_DISCONNECTED"
                        suggested_action = (
                            "Session was stale and has been removed. "
                            "Reconnect with a server-mounted guest secret reference."
                        )
                    elif "timed out" in error_msg.lower() or "timeout" in error_msg.lower():
                        error_code = "TIMEOUT"
                        suggested_action = "Config commands timed out. Increase read_timeout or check device responsiveness."
                    else:
                        error_code = "COMMAND_FAILED"
                        suggested_action = "Check config command syntax and device state."

                    completed_at = datetime.now(timezone.utc)
                    exec_time = (completed_at - job.started_at).total_seconds()

                    return {
                        "completed": False,  # Mark as failed
                        "job_id": job.job_id,
                        "output": job.output if job.output else "",
                        "output_truncated": job.output_truncated,
                        "execution_time": exec_time,
                        "started_at": job.started_at,
                        "completed_at": completed_at,
                        "error": error_msg,
                        "error_code": error_code,
                        "suggested_action": suggested_action
                    }

        # Still running
        return {
            "completed": False,
            "job_id": job.job_id,
            "message": f"Config commands running. Poll GET /ssh/job/{node_name}/{job.job_id} for status.",
            "started_at": job.started_at
        }

    async def _run_config_set(
        self,
        node_name: SessionIdentity,
        job_id: str,
        config_commands: list,
        exit_config_mode: bool,
    ) -> str:
        async with self._target_operation_lock(node_name):
            return await self._execute_config_set(
                node_name,
                job_id,
                config_commands,
                exit_config_mode,
            )

    async def _execute_config_set(
        self,
        node_name: SessionIdentity,
        job_id: str,
        config_commands: list,
        exit_config_mode: bool
    ) -> str:
        """Execute config_set and update job"""
        session = self.sessions[node_name]
        connection = self.connections[node_name]

        job = next((j for j in session.jobs if j.job_id == job_id), None)
        if not job:
            raise ValueError(f"Job {job_id} not found")

        try:
            output = await self._run_netmiko_blocking(
                connection.send_config_set,
                config_commands,
                exit_config_mode=exit_config_mode
            )
            output = self.redact_sensitive_text(node_name, output)
            output, was_truncated = truncate_utf8(output, MAX_JOB_OUTPUT_BYTES)

            self._retain_job_output(session, job, output, was_truncated)
            job.status = "completed"
            job.completed_at = datetime.now(timezone.utc)
            job.execution_time = (job.completed_at - job.started_at).total_seconds()

            await self._append_to_buffer(node_name, output)

            logger.info(f"Config commands completed: {node_name} ({job.execution_time:.2f}s)")
            return output

        except asyncio.CancelledError:
            job.status = "failed"
            job.error = "SSH configuration interrupted after dispatch; device-side outcome is uncertain."
            job.completed_at = datetime.now(timezone.utc)
            job.execution_time = (job.completed_at - job.started_at).total_seconds()
            raise
        except Exception as e:
            error_str = str(e)

            # Detect socket closure and cleanup stale session (v0.1.6)
            if "Socket is closed" in error_str or "Socket error" in error_str:
                logger.warning("Stale SSH session for %s; cleaning up", node_name)

                # Mark job as failed
                job.status = "failed"
                job.error = "SSH connection closed - session was stale"
                job.completed_at = datetime.now(timezone.utc)
                job.execution_time = (job.completed_at - job.started_at).total_seconds()

                # Cleanup stale session
                await self._disconnect_session_locked(node_name)

                # Raise informative error
                raise RuntimeError(
                    "SSH connection closed; the session was removed. Reconnect through an approved credential-safe process."
                ) from None

            # Other errors - just mark job as failed
            job.status = "failed"
            job.error = _safe_operation_error(e, "configuration")
            job.completed_at = datetime.now(timezone.utc)
            job.execution_time = (job.completed_at - job.started_at).total_seconds()
            logger.warning("SSH configuration failed for %s (%s)", node_name, type(e).__name__)
            raise RuntimeError(job.error) from None

    # ========================================================================
    # Buffer Management (Storage System 1)
    # ========================================================================

    async def _append_to_buffer(self, node_name: SessionIdentity, output: str):
        """Append output and retain at most the configured UTF-8 byte window."""
        session = self.sessions[node_name]
        session.buffer += output
        session.buffer_size_bytes += utf8_size(output)

        if session.buffer_size_bytes > self.max_buffer_size_bytes:
            retained = session.buffer.encode("utf-8", errors="replace")[-self.trim_buffer_size_bytes:]
            # A byte suffix may begin inside a multibyte code point. Drop that
            # incomplete prefix rather than retaining invalid UTF-8 or exceeding the cap.
            session.buffer = retained.decode("utf-8", errors="ignore")
            session.buffer_size_bytes = utf8_size(session.buffer)
            session.buffer_read_pos = 0  # The previous diff cursor referred to discarded text.
            session.buffer_retention_truncated = True
            logger.info("SSH buffer retention trimmed for %s", node_name)

    def get_buffer(
        self,
        node_name: SessionIdentity,
        mode: str = "diff",
        pages: int = 1,
        pattern: Optional[str] = None,
        case_insensitive: bool = False,
        invert: bool = False,
        before: int = 0,
        after: int = 0,
        context: int = 0
    ) -> tuple[str, bool, Optional[bool]]:
        """
        Read continuous buffer (like console read_console)

        Modes:
        - diff: New output since last read
        - last_page: Last ~25 lines
        - num_pages: Last N pages
        - all: Entire buffer

        Grep Parameters (optional):
        - pattern: Regex pattern to filter output
        - case_insensitive: Ignore case when matching (grep -i)
        - invert: Return non-matching lines (grep -v)
        - before/after/context: Context lines around matches (grep -B/-A/-C)
        """
        if node_name not in self.sessions:
            raise ValueError(f"No session for {node_name}")

        session = self.sessions[node_name]

        # Update activity timestamp (v0.1.6)
        self._update_activity(node_name)

        # Get output based on mode
        diff_start_pos = session.buffer_read_pos if mode == "diff" else None
        if mode == "diff":
            # Return new output since last read
            output = session.buffer[session.buffer_read_pos:]
            if not output:
                output = "No new output"

        elif mode == "last_page":
            # Return last ~25 lines
            lines = session.buffer.splitlines()
            output = '\n'.join(lines[-25:]) if len(lines) > 25 else session.buffer

        elif mode == "num_pages":
            # Return last N pages
            lines = session.buffer.splitlines()
            lines_to_return = 25 * pages
            output = '\n'.join(lines[-lines_to_return:]) if len(lines) > lines_to_return else session.buffer

        elif mode == "all":
            output = session.buffer

        else:
            raise ValueError(f"Invalid mode: {mode}")

        # Apply grep filter if pattern provided
        if pattern:
            output = self._grep_filter(
                output,
                pattern,
                case_insensitive=case_insensitive,
                invert=invert,
                before=before,
                after=after,
                context=context
            )

        bounded_output, output_truncated = truncate_utf8(output, MAX_BUFFER_RESPONSE_BYTES)
        diff_cursor_advanced: Optional[bool] = None
        if mode == "diff":
            if not output_truncated:
                session.buffer_read_pos = len(session.buffer)
                diff_cursor_advanced = True
            elif not pattern:
                # The unfiltered output is a direct slice of the source buffer, so
                # advance only over the prefix actually delivered before the marker.
                delivered_prefix = bounded_output.removesuffix(OUTPUT_TRUNCATION_MARKER)
                session.buffer_read_pos = min(
                    len(session.buffer),
                    (diff_start_pos or 0) + len(delivered_prefix),
                )
                diff_cursor_advanced = True
            else:
                # Grep output adds line numbers/context, so a truncated response
                # cannot be mapped back to a safe source-buffer offset.
                diff_cursor_advanced = False

        return bounded_output, output_truncated, diff_cursor_advanced

    def _grep_filter(
        self,
        text: str,
        pattern: str,
        case_insensitive: bool = False,
        invert: bool = False,
        before: int = 0,
        after: int = 0,
        context: int = 0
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
        if len(pattern) > MAX_EXPECT_PATTERN_CHARS:
            raise SSHRegexFilterError("Regex pattern exceeds the 256 character limit.")
        if len(text) > MAX_REGEX_INPUT_BYTES or utf8_size(text) > MAX_REGEX_INPUT_BYTES:
            raise SSHRegexFilterError("Regex input exceeds the 1 MiB limit; select a smaller buffer window.")

        flags = regex.IGNORECASE if case_insensitive else 0
        try:
            compiled_pattern = regex.compile(pattern, flags)
        except regex.error:
            raise SSHRegexFilterError("Invalid regex pattern.") from None

        lines = text.splitlines()
        matching_indices = set()
        deadline = time.monotonic() + REGEX_TIME_BUDGET_SECONDS

        # Find matching lines
        for i, line in enumerate(lines):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SSHRegexFilterError("Regex filtering exceeded the 50 ms request budget.")
            try:
                matches = bool(compiled_pattern.search(line, timeout=remaining))
            except TimeoutError:
                raise SSHRegexFilterError("Regex filtering exceeded the 50 ms request budget.") from None
            if invert:
                matches = not matches
            if matches:
                matching_indices.add(i)

        # Merge context intervals in O(input lines), even for a pattern matching every line.
        context_delta = [0] * (len(lines) + 1)
        for idx in matching_indices:
            start = max(0, idx - before)
            end = min(len(lines), idx + after + 1)
            context_delta[start] += 1
            context_delta[end] -= 1

        # Build output with line numbers (1-indexed, grep -n style)
        if not matching_indices:
            return ""

        result = []
        coverage = 0
        for idx, line in enumerate(lines):
            coverage += context_delta[idx]
            if coverage > 0:
                result.append(f"{idx + 1}: {line}")

        return '\n'.join(result)

    # ========================================================================
    # Command History (Storage System 2)
    # ========================================================================

    def get_history(
        self,
        node_name: SessionIdentity,
        limit: int = 50,
        search: Optional[str] = None
    ) -> list[JobSummary]:
        """
        Get command history in execution order

        Returns JobSummary list (abbreviated for listings)
        """
        if node_name not in self.sessions:
            raise ValueError(f"No session for {node_name}")

        session = self.sessions[node_name]
        self._update_activity(node_name)
        jobs = session.jobs

        # Filter by search term
        if search:
            jobs = [j for j in jobs if search.lower() in j.command.lower()]

        # Convert to summaries
        summaries = [
            JobSummary(
                job_id=j.job_id,
                command=j.command,
                status=j.status,
                started_at=j.started_at,
                completed_at=j.completed_at,
                execution_time=j.execution_time,
                output_size=utf8_size(j.output),
                output_truncated=j.output_truncated,
                output_evicted=j.output_evicted,
            )
            for j in jobs
        ]

        # Return last N jobs
        return summaries[-limit:]

    def get_job(self, node_name: SessionIdentity, job_id: str) -> Optional[Job]:
        """Get specific job with full output"""
        if node_name not in self.sessions:
            raise ValueError(f"No session for {node_name}")

        session = self.sessions[node_name]
        job = next((j for j in session.jobs if j.job_id == job_id), None)
        if job is not None:
            self._update_activity(node_name)
        return job

    # ========================================================================
    # Session Cleanup
    # ========================================================================

    async def cleanup_sessions(
        self,
        keep_nodes: list[str],
        clean_all: bool,
        project_id: str | None = None,
        all_scopes: bool = False,
    ) -> Tuple[list[str], list[str], list[str]]:
        """
        Clean orphaned/all sessions

        Returns:
            (cleaned_nodes, kept_nodes, busy_nodes)
        """
        cleaned = []
        kept = []
        busy = []

        if clean_all:
            # Clean all sessions
            for node_name in list(self.sessions.keys()):
                session = self.sessions.get(node_name)
                if not all_scopes and (session is None or session.project_id != project_id):
                    continue
                if self._active_job_for(node_name) is not None or self._target_lock_users.get(node_name, 0):
                    kept.append(split_session_identity(node_name)[1])
                    busy.append(split_session_identity(node_name)[1])
                    continue
                try:
                    if await self.disconnect_session(node_name):
                        cleaned.append(split_session_identity(node_name)[1])
                except SSHSessionBusyError:
                    kept.append(split_session_identity(node_name)[1])
                    busy.append(split_session_identity(node_name)[1])
        else:
            # Clean sessions not in keep_nodes
            for node_name in list(self.sessions.keys()):
                session = self.sessions.get(node_name)
                if not all_scopes and (session is None or session.project_id != project_id):
                    continue
                logical_node_name = split_session_identity(node_name)[1]
                if logical_node_name not in keep_nodes:
                    if self._active_job_for(node_name) is not None or self._target_lock_users.get(node_name, 0):
                        kept.append(split_session_identity(node_name)[1])
                        busy.append(split_session_identity(node_name)[1])
                        continue
                    try:
                        if await self.disconnect_session(node_name):
                            cleaned.append(split_session_identity(node_name)[1])
                    except SSHSessionBusyError:
                        kept.append(split_session_identity(node_name)[1])
                        busy.append(split_session_identity(node_name)[1])
                else:
                    kept.append(split_session_identity(node_name)[1])

        logger.info("Cleanup: cleaned=%s, kept=%s, busy=%s", cleaned, kept, busy)
        return cleaned, kept, busy
