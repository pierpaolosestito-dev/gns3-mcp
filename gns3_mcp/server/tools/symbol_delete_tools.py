"""Confirmed deletion of one inventory-listed custom GNS3 symbol."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
from typing import Any

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from models import SymbolInfo
from tools.symbol_tools import _read_symbol_inventory, _safe_symbol

_PLAN_KEY = secrets.token_bytes(32)
_OUTPUT_MAX_BYTES = 32 * 1024
_DISPATCH_TIMEOUT_SECONDS = 35.0
_READBACK_TIMEOUT_SECONDS = 25.0


def _json(value: dict[str, Any]) -> str:
    output = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(output.encode("utf-8")) > _OUTPUT_MAX_BYTES:
        raise ValueError("Symbol delete result exceeds the output limit")
    return output


def _fingerprint(plan: dict[str, Any]) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _custom_record(symbols: list[SymbolInfo], symbol_id: str) -> SymbolInfo:
    matches = [item for item in symbols if item.symbol_id == symbol_id]
    if len(matches) != 1:
        raise ValueError("symbol_id is not present exactly once in the current inventory")
    record = matches[0]
    if record.builtin or record.symbol_id.startswith(":/"):
        raise PermissionError("Only an inventory-listed custom symbol can be deleted")
    return record


async def _read_plan(gns3: Any, symbol_id: str) -> tuple[SymbolInfo, dict[str, Any]]:
    exact_symbol_id = _safe_symbol(symbol_id)
    if exact_symbol_id.startswith(":/"):
        raise PermissionError("Built-in symbols cannot be deleted")
    symbols = await _read_symbol_inventory(gns3)
    record = _custom_record(symbols, exact_symbol_id)
    server_identity = getattr(gns3, "base_url", "configured-controller")
    plan = {
        "server_identity": server_identity,
        "symbol": record.model_dump(mode="json"),
        "effect": "Permanently delete one custom controller symbol shared by projects and templates.",
        "references_scanned": False,
        "if_match_supported": False,
    }
    return record, plan


def _preview(
    record: SymbolInfo,
    fingerprint: str,
    *,
    status: str,
    message: str,
) -> str:
    return _json(
        {
            "status": status,
            "message": message,
            "symbol_id": record.symbol_id,
            "filename": record.filename,
            "theme": record.theme,
            "builtin": False,
            "references_scanned": False,
            "impact_warning": (
                "The symbol is controller-wide; existing nodes or templates may reference it "
                "and can render a fallback icon after deletion."
            ),
            "if_match_supported": False,
            "effects": ["Delete the exact custom symbol file from the GNS3 controller."],
            "plan_hmac_sha256": fingerprint,
            "confirmation_required": status in {"ready_for_confirmation", "confirmation_required"},
            "next_action": (
                "Repeat with confirm=true and this exact expected_plan_hmac_sha256."
                if status in {"ready_for_confirmation", "confirmation_required"}
                else None
            ),
        }
    )


async def symbol_delete_impl(
    gns3: Any,
    *,
    symbol_id: str,
    confirm: bool = False,
    expected_plan_hmac_sha256: str | None = None,
) -> str:
    """Preview or confirm one custom-symbol deletion and reconcile its inventory state."""
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")
    try:
        record, plan = await asyncio.wait_for(
            _read_plan(gns3, symbol_id), timeout=_READBACK_TIMEOUT_SECONDS
        )
        fingerprint = _fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except PermissionError:
        return _json(
            {
                "status": "blocked",
                "message": "Only an exact custom symbol observed in the controller inventory may be deleted.",
                "controller_mutation_sent": False,
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "error_type": type(exc).__name__,
                "message": "The exact custom symbol could not be verified in a complete bounded inventory.",
                "controller_mutation_sent": False,
            }
        )

    if not confirm:
        return _preview(
            record,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the controller-wide symbol deletion and its possible impact on existing topology, then confirm.",
        )
    if (
        not isinstance(expected_plan_hmac_sha256, str)
        or len(expected_plan_hmac_sha256) != 64
        or any(char not in "0123456789abcdefABCDEF" for char in expected_plan_hmac_sha256)
    ):
        return _preview(
            record,
            fingerprint,
            status="confirmation_required",
            message="No DELETE was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_hmac_sha256.casefold(), fingerprint):
        return _preview(
            record,
            fingerprint,
            status="plan_changed",
            message="The symbol inventory or controller target changed; no DELETE was sent.",
        )

    try:
        current_record, current_plan = await asyncio.wait_for(
            _read_plan(gns3, symbol_id), timeout=_READBACK_TIMEOUT_SECONDS
        )
        current_fingerprint = _fingerprint(current_plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "error_type": type(exc).__name__,
                "message": "The final exact-symbol recheck failed; no DELETE was sent.",
                "controller_mutation_sent": False,
            }
        )
    if not hmac.compare_digest(current_fingerprint, expected_plan_hmac_sha256.casefold()):
        return _preview(
            current_record,
            current_fingerprint,
            status="plan_changed",
            message="The exact symbol or controller target changed during recheck; no DELETE was sent.",
        )

    try:
        ensure_mutations_allowed("delete custom GNS3 symbol")
    except MutationPolicyError:
        return _preview(
            current_record,
            current_fingerprint,
            status="blocked",
            message="The mutation policy blocked controller symbol deletion.",
        )
    except ValueError:
        return _preview(
            current_record,
            current_fingerprint,
            status="blocked",
            message="The mutation policy configuration is invalid; no DELETE was sent.",
        )

    acknowledged = False
    dispatch_error_type: str | None = None
    try:
        await asyncio.wait_for(
            gns3.delete_symbol(current_record.symbol_id),
            timeout=_DISPATCH_TIMEOUT_SECONDS,
        )
        acknowledged = True
    except asyncio.CancelledError:
        try:
            await asyncio.shield(
                asyncio.wait_for(
                    _read_symbol_inventory(gns3), timeout=_READBACK_TIMEOUT_SECONDS
                )
            )
        except Exception:
            pass
        raise
    except Exception as exc:
        dispatch_error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            _read_symbol_inventory(gns3), timeout=_READBACK_TIMEOUT_SECONDS
        )
    )
    try:
        after = await asyncio.shield(readback_task)
        still_present = any(item.symbol_id == current_record.symbol_id for item in after)
    except asyncio.CancelledError:
        try:
            await asyncio.shield(readback_task)
        except Exception:
            pass
        raise
    except Exception as exc:
        return _json(
            {
                "status": "uncertain",
                "controller_acknowledged": acknowledged,
                "controller_mutation_sent": True,
                "symbol_id": current_record.symbol_id,
                "filename": current_record.filename,
                "readback_complete": False,
                "dispatch_error_type": dispatch_error_type,
                "readback_error_type": type(exc).__name__,
                "automatic_retry": False,
                "message": "The DELETE may have taken effect, but a complete inventory read-back failed; inspect the controller before retrying.",
            }
        )

    if acknowledged and not still_present:
        status = "deleted"
        message = "GNS3 acknowledged the DELETE and the exact symbol is absent from the refreshed controller inventory."
    elif acknowledged:
        status = "partial"
        message = "GNS3 acknowledged the DELETE, but the exact symbol remains in inventory. Do not retry automatically."
    elif not still_present:
        status = "uncertain"
        message = "The DELETE was not acknowledged and the symbol is absent; another client may have changed it. Do not retry automatically."
    else:
        status = "failed"
        message = "The DELETE was not acknowledged and the symbol remains in inventory; inspect the controller before retrying."

    return _json(
        {
            "status": status,
            "controller_acknowledged": acknowledged,
            "controller_mutation_sent": True,
            "symbol_id": current_record.symbol_id,
            "filename": current_record.filename,
            "builtin": False,
            "controller_inventory_absent": not still_present,
            "references_scanned": False,
            "if_match_supported": False,
            "dispatch_error_type": dispatch_error_type,
            "automatic_retry": False,
            "message": message,
        }
    )
