"""Serialize console read/command transactions by manager and node name."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from functools import wraps
from typing import Any, AsyncIterator, Callable
from weakref import WeakValueDictionary


_LOCKS: WeakValueDictionary[tuple[int, str], asyncio.Lock] = WeakValueDictionary()
_ACTIVE_TOKENS: dict[tuple[int, str], object] = {}
_LOCK_OWNERS: dict[tuple[int, str], asyncio.Task[Any]] = {}


@asynccontextmanager
async def console_operation(
    console_manager: object,
    node_name: str,
    operation_token: object | None = None,
) -> AsyncIterator[object]:
    """Hold a node transaction lock, with explicit reentry for bounded child tasks."""
    task = asyncio.current_task()
    if task is None:
        raise RuntimeError("console operation requires an asyncio task")
    lock_key = (id(console_manager), node_name)

    # asyncio.wait_for() runs a coroutine in a child task. Only a token created
    # while this exact lock is held may cross that task boundary; a child task
    # that merely inherits ContextVars cannot bypass another operation's lock.
    if operation_token is not None:
        if _ACTIVE_TOKENS.get(lock_key) is not operation_token:
            raise RuntimeError("console operation token is not active for this node")
        yield operation_token
        return

    if _LOCK_OWNERS.get(lock_key) is task:
        yield _ACTIVE_TOKENS.get(lock_key)
        return

    lock = _LOCKS.get(lock_key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[lock_key] = lock
    async with lock:
        operation_token_value = object()
        _ACTIVE_TOKENS[lock_key] = operation_token_value
        _LOCK_OWNERS[lock_key] = task
        try:
            yield operation_token_value
        finally:
            if _ACTIVE_TOKENS.get(lock_key) is operation_token_value:
                _ACTIVE_TOKENS.pop(lock_key, None)
                _LOCK_OWNERS.pop(lock_key, None)


def serialized_console_operation(function: Callable[..., Any]) -> Callable[..., Any]:
    """Serialize an async helper whose first arguments are app and node_name."""

    @wraps(function)
    async def wrapper(app: Any, node_name: str, *args: Any, **kwargs: Any) -> Any:
        operation_token = kwargs.pop("_console_operation_token", None)
        async with console_operation(
            app.console, node_name, operation_token=operation_token
        ):
            return await function(app, node_name, *args, **kwargs)

    return wrapper
