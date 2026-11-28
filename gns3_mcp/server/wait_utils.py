"""Bounded, state-authoritative asynchronous wait helpers."""

from __future__ import annotations

import asyncio
import math
from dataclasses import asdict, dataclass
from typing import Awaitable, Callable, Literal


WaitStatus = Literal["reached", "timed_out", "not_found", "unknown", "read_error"]


class WaitAbort(Exception):
    """Stop polling immediately when the caller detects a non-retryable scope change."""


@dataclass(frozen=True, slots=True)
class StateObservation:
    """Minimal observation from an exact-scope state read."""

    found: bool
    state: str | None


@dataclass(frozen=True, slots=True)
class StateWaitResult:
    """Outcome of a bounded wait; never contains raw API data or exception text."""

    status: WaitStatus
    target_state: str
    observed_state: str | None
    state_observed: bool
    read_count: int
    elapsed_seconds: float
    read_error_type: str | None = None

    def as_dict(self) -> dict[str, str | int | float | bool | None]:
        return asdict(self)


async def wait_for_state(
    read_state: Callable[[], Awaitable[StateObservation]],
    target_state: str,
    timeout_seconds: int | float,
    *,
    on_poll: Callable[[float], Awaitable[None]] | None = None,
    initial_interval_seconds: float = 0.25,
    max_interval_seconds: float = 2.0,
    backoff_factor: float = 1.5,
    read_timeout_seconds: float = 10.0,
) -> StateWaitResult:
    """Poll one exact target with a monotonic deadline and a bounded final read.

    The requested timeout bounds polling. A final authoritative read may take up
    to ``read_timeout_seconds`` after the deadline so a transition at the edge
    is not incorrectly reported as unobserved. A zero timeout performs exactly
    one bounded status read.
    """
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int | float)
        or not 0 <= timeout_seconds <= 300
    ):
        raise ValueError("timeout_seconds must be between 0 and 300")
    if not isinstance(target_state, str) or not target_state or len(target_state) > 64:
        raise ValueError("target_state must be a non-empty state name")
    if (
        not math.isfinite(initial_interval_seconds)
        or not math.isfinite(max_interval_seconds)
        or not math.isfinite(backoff_factor)
        or not math.isfinite(read_timeout_seconds)
        or initial_interval_seconds <= 0
        or max_interval_seconds < initial_interval_seconds
        or backoff_factor < 1
        or read_timeout_seconds <= 0
    ):
        raise ValueError("Polling intervals and read timeout are invalid")

    loop = asyncio.get_running_loop()
    started_at = loop.time()
    deadline = started_at + float(timeout_seconds)
    read_count = 0
    last_state: str | None = None
    state_observed = False
    last_error_type: str | None = None
    interval = initial_interval_seconds

    async def _report_progress() -> None:
        if on_poll is None:
            return
        try:
            await on_poll(loop.time() - started_at)
        except Exception:
            # Progress reporting is advisory and must not change the wait result.
            return

    async def _read(timeout: float) -> tuple[StateObservation | None, str | None, bool]:
        nonlocal read_count
        read_count += 1
        try:
            observation = await asyncio.wait_for(read_state(), timeout=timeout)
            if (
                not isinstance(observation, StateObservation)
                or not isinstance(observation.found, bool)
                or (observation.state is not None and not isinstance(observation.state, str))
            ):
                await _report_progress()
                return None, "InvalidObservation", False
            await _report_progress()
            return observation, None, False
        except WaitAbort:
            await _report_progress()
            return None, "WaitAbort", True
        except Exception as exc:
            await _report_progress()
            return None, type(exc).__name__, False

    async def _finish(
        status: WaitStatus,
        *,
        observation: StateObservation | None = None,
        error_type: str | None = None,
    ) -> StateWaitResult:
        observed = last_state
        observed_flag = state_observed
        if observation is not None:
            if observation.found:
                observed = observation.state
                observed_flag = observation.state is not None
            else:
                observed = None
                observed_flag = False
        return StateWaitResult(
            status=status,
            target_state=target_state,
            observed_state=observed,
            state_observed=observed_flag,
            read_count=read_count,
            elapsed_seconds=round(loop.time() - started_at, 3),
            read_error_type=error_type,
        )

    # timeout=0 means a single status snapshot, not a sleep-only timeout.
    final_only = timeout_seconds == 0
    while not final_only:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        observation, error_type, should_abort = await _read(min(read_timeout_seconds, remaining))
        if should_abort:
            return await _finish("read_error", error_type=error_type)
        if observation is not None:
            last_error_type = None
            if not observation.found:
                return await _finish("not_found", observation=observation)
            if observation.state is None or not observation.state:
                return await _finish("unknown", observation=observation)
            last_state = observation.state
            state_observed = True
            if observation.state == target_state:
                return await _finish("reached", observation=observation)
        else:
            last_error_type = error_type

        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        await asyncio.sleep(min(interval, remaining))
        interval = min(max_interval_seconds, interval * backoff_factor)

    # Always make one final, bounded read before returning a timeout.
    observation, error_type, should_abort = await _read(read_timeout_seconds)
    if should_abort:
        return await _finish("read_error", error_type=error_type)
    if observation is None:
        return await _finish("read_error", error_type=error_type or last_error_type)
    if not observation.found:
        return await _finish("not_found", observation=observation)
    if observation.state is None or not observation.state:
        return await _finish("unknown", observation=observation)
    last_state = observation.state
    state_observed = True
    if observation.state == target_state:
        return await _finish("reached", observation=observation)
    return await _finish("timed_out", observation=observation)
