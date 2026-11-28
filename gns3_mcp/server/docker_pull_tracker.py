"""Bounded process-local state for Docker pull observations."""

from __future__ import annotations

import asyncio
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timezone


MAX_DOCKER_PULL_OPERATIONS = 128
DOCKER_PULL_OPERATION_TTL_SECONDS = 30 * 60
_OPERATION_ID_RE = re.compile(r"^[0-9a-f]{32}$")


@dataclass(frozen=True, slots=True)
class DockerPullOperation:
    """Safe metadata only; no image layers, event payloads, or raw errors."""

    operation_id: str
    compute_id: str
    image: str
    created_at: str
    created_monotonic: float
    initial_fingerprint: str
    initial_match_count: int
    submission_status: str = "submitting"
    observed_status: str | None = None
    observed_fingerprint: str | None = None
    observed_match_count: int | None = None
    observed_at: str | None = None


class DockerPullTracker:
    """Keep at most 128 recent operations for 30 minutes per MCP process."""

    def __init__(self) -> None:
        self._operations: OrderedDict[str, DockerPullOperation] = OrderedDict()
        self._lock = asyncio.Lock()

    @staticmethod
    def valid_operation_id(operation_id: str) -> bool:
        return isinstance(operation_id, str) and _OPERATION_ID_RE.fullmatch(operation_id) is not None

    def _purge_expired(self, now: float) -> None:
        expired = [
            operation_id
            for operation_id, operation in self._operations.items()
            if now - operation.created_monotonic >= DOCKER_PULL_OPERATION_TTL_SECONDS
        ]
        for operation_id in expired:
            self._operations.pop(operation_id, None)

    async def create(
        self,
        operation_id: str,
        compute_id: str,
        image: str,
        initial_fingerprint: str,
        initial_match_count: int,
    ) -> DockerPullOperation:
        if (
            not self.valid_operation_id(operation_id)
            or not compute_id
            or not image
            or not re.fullmatch(r"[0-9a-f]{64}", initial_fingerprint)
            or isinstance(initial_match_count, bool)
            or not isinstance(initial_match_count, int)
            or initial_match_count < 0
        ):
            raise ValueError("Invalid Docker pull operation metadata")
        now = time.monotonic()
        record = DockerPullOperation(
            operation_id=operation_id,
            compute_id=compute_id,
            image=image,
            created_at=datetime.now(timezone.utc).isoformat(),
            created_monotonic=now,
            initial_fingerprint=initial_fingerprint,
            initial_match_count=initial_match_count,
        )
        async with self._lock:
            self._purge_expired(now)
            if operation_id in self._operations:
                raise ValueError("Duplicate Docker pull operation ID")
            if len(self._operations) >= MAX_DOCKER_PULL_OPERATIONS:
                evictable_id = next(
                    (
                        key
                        for key, current in self._operations.items()
                        if current.submission_status != "submitting"
                    ),
                    None,
                )
                if evictable_id is None:
                    raise ValueError("Docker pull tracker has no evictable operation record")
                self._operations.pop(evictable_id, None)
            self._operations[operation_id] = record
            self._operations.move_to_end(operation_id)
        return record

    async def get(
        self, operation_id: str, compute_id: str, image: str
    ) -> DockerPullOperation | None:
        if not self.valid_operation_id(operation_id):
            return None
        now = time.monotonic()
        async with self._lock:
            self._purge_expired(now)
            record = self._operations.get(operation_id)
            if record is None or record.compute_id != compute_id or record.image != image:
                return None
            return replace(record)

    async def update_submission(self, operation_id: str, submission_status: str) -> bool:
        if submission_status not in {"submitted", "submission_uncertain"}:
            return False
        now = time.monotonic()
        async with self._lock:
            self._purge_expired(now)
            record = self._operations.get(operation_id)
            if record is None:
                return False
            self._operations[operation_id] = replace(
                record,
                submission_status=submission_status,
            )
            return True

    async def update_observation(
        self,
        operation_id: str,
        *,
        observed_status: str,
        observed_fingerprint: str | None,
        observed_match_count: int | None,
    ) -> bool:
        now = time.monotonic()
        if observed_fingerprint is not None and not re.fullmatch(r"[0-9a-f]{64}", observed_fingerprint):
            return False
        if observed_match_count is not None and (
            isinstance(observed_match_count, bool)
            or not isinstance(observed_match_count, int)
            or observed_match_count < 0
        ):
            return False
        async with self._lock:
            self._purge_expired(now)
            record = self._operations.get(operation_id)
            if record is None:
                return False
            self._operations[operation_id] = replace(
                record,
                observed_status=observed_status,
                observed_fingerprint=observed_fingerprint,
                observed_match_count=observed_match_count,
                observed_at=datetime.now(timezone.utc).isoformat(),
            )
            return True
