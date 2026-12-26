"""CLI paper buy and sell: one order, priced from a verified curve read.

The path is ``exec.quote``, then ``exec.simulate``, then ``exec.place``, each
called once. A buy needs an unconsumed human approval whose ticket, mint,
size and slippage match the command. A curve that fails, is missing, is
stale, or does not back its real SOL reserves refuses before any send. An
unknown confirmation is reported as UNKNOWN RESULT and is not retried.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pumpgrok.cli.codes import EXIT_CONFIG, EXIT_LIVE, EXIT_OK
from pumpgrok.cli.errors import _refuse_forbidden_seat, _say, _tool_error
from pumpgrok.cli.validators import _utc_now, size_sol_to_lamports
from pumpgrok.cli.wiring import _run_wired
from pumpgrok.config.settings import Settings
from pumpgrok.core.adapter import OrderRequest, Side
from pumpgrok.core.approvals import ApprovalRecord, signed_payload_trusted
from pumpgrok.core.errors import OrderRejectedError, OrderUnknownError, PumpgrokError
from pumpgrok.core.ids import IdFactory
from pumpgrok.core.tool import Tool, ToolOutput
from pumpgrok.datafeed.curve_reader import (
    CurveReadError,
    VerifiedCurve,
    admit_verified_curve,
    fetch_verified_curve,
)
from pumpgrok.datafeed.price import LivePriceSource
from pumpgrok.events.constants import STALE_AFTER_S
from pumpgrok.events.sources import SourceSupervisor
from pumpgrok.execution import PaperAdapter
from pumpgrok.ledger.paths import PAPER_LEDGER_PATH
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.replay.clock import WallClock
from pumpgrok.replay.rng import make_rng
from pumpgrok.risk.engine.constants import BUY_SEAT, SELL_SEAT

log = logging.getLogger("pumpgrok.cli")

# Wrapped SOL. The quote tool prices the token mint on the other leg; the fill
# itself comes from the bonding-curve reserves, not from this mint.
_WRAPPED_SOL = "So11111111111111111111111111111111111111112"
_MATCH_DECISION = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
_UNKNOWN = "UNKNOWN RESULT - reconcile the ledger before any new order"
_CURVE_FAILED = "curve read failed; no paper order was sent"
_COMPLETE = "curve is complete; no paper order was sent"
_STALE = "curve price is stale; no paper order was sent"


@dataclass(slots=True)
class _Order:
    """One CLI paper command and the live curve source it prices from."""

    tools: list[Tool]
    args: Any
    settings: Settings
    prices: LivePriceSource
    health: SourceSupervisor
    clock: WallClock
    adapter: PaperAdapter | None
    lamports: int
    verb: str


def run_paper_trade(args: Any, settings: Settings) -> int:
    """Place one paper buy or sell, or refuse before any send."""
    verb = f"paper {args.cmd}"
    refused = _refuse_forbidden_seat(args.seat, verb)
    if refused is not None:
        return refused
    lamports = size_sol_to_lamports(args.size_sol)
    if lamports > settings.risk.paper_equity_lamports:
        _say(sys.stderr, "usage error: --size-sol exceeds paper equity")
        return EXIT_CONFIG
    if settings.effective_mode != "paper":
        _say(sys.stderr, "refused: paper trades do not run in live mode")
        return EXIT_LIVE
    if args.slippage_bps < 1:
        return _tool_error(verb, "invalid_arguments", "slippage_bps must be 1-10000")

    clock = WallClock()
    data_dir = Path("var") / "desk"
    data_dir.mkdir(parents=True, exist_ok=True)
    health = SourceSupervisor(
        clock,
        make_rng(settings.replay.seed),
        path=data_dir / "cli-price-cursor.sqlite",
    )
    prices = LivePriceSource(
        clock=clock,
        health=health,
        max_age_s=STALE_AFTER_S,
        max_observations=64,
    )
    held: dict[str, PaperAdapter] = {}

    async def use(tools: list[Tool]) -> int:
        return await _one_order(
            _Order(
                tools=tools,
                args=args,
                settings=settings,
                prices=prices,
                health=health,
                clock=clock,
                adapter=held.get("adapter"),
                lamports=lamports,
                verb=verb,
            )
        )

    try:
        return _run_wired(
            verb,
            args.seat,
            settings,
            ("exec.quote", "exec.simulate", "exec.place"),
            use,
            live_source=prices,
            clock=clock,
            on_adapter=_keep_adapter(held),
        )
    finally:
        health.close()


def _keep_adapter(held: dict[str, PaperAdapter]) -> Callable[[object], None]:
    """Return a callback that keeps the paper adapter the registry just built."""

    def capture(adapter: object) -> None:
        if isinstance(adapter, PaperAdapter):
            held["adapter"] = adapter

    return capture


async def _one_order(order: _Order) -> int:
    """Read the curve, then quote, simulate and place exactly once."""
    ready = await _ready(order)
    if isinstance(ready, int):
        return ready
    quote_id = await _quote(order)
    if isinstance(quote_id, int):
        return quote_id
    preview = await _simulate(order, quote_id)
    if preview is not None:
        return preview
    marked = await _mark(order)
    if marked is not None:
        return marked
    return await _place(order, quote_id)


async def _ready(order: _Order) -> int | None:
    """Refuse before any tool call. None means the curve and the approval bind."""
    if order.adapter is None:
        return _tool_error(order.verb, "curve_unavailable", _CURVE_FAILED)
    side = _refuse_wrong_side(order)
    if side is not None:
        return side
    reading = await _load_curve(order)
    if isinstance(reading, int):
        return reading
    return _approval_refusal(order)


def _refuse_wrong_side(order: _Order) -> int | None:
    """Refuse a buy from anyone but sniper, and a sell from anyone but exit.

    This is the same seat rule the risk engine enforces at place time. It runs
    before the curve read so a wrong-seat attempt does not open an RPC call.
    Observe-only and latched seats still meet that rule at place.
    """
    seat = str(order.args.seat)
    if order.args.cmd == "buy" and seat != BUY_SEAT:
        return _tool_error(order.verb, "seat_may_trade", f"buys only from {BUY_SEAT}")
    if order.args.cmd != "buy" and seat != SELL_SEAT:
        return _tool_error(order.verb, "seat_may_trade", f"sells only from {SELL_SEAT}")
    return None


async def _load_curve(order: _Order) -> VerifiedCurve | int:
    """Verify the curve over RPC and admit it. An int result is the refusal."""
    try:
        reading = await fetch_verified_curve(
            endpoints=list(order.settings.rpc.endpoints),
            api_key=order.settings.rpc.api_key,
            clock=order.clock,
            rng=make_rng(order.settings.replay.seed),
            mint=str(order.args.mint),
        )
    except CurveReadError as exc:
        return _tool_error(order.verb, exc.code, exc.message)
    if reading.complete:
        return _tool_error(order.verb, "curve_complete", _COMPLETE)
    try:
        admit_verified_curve(order.prices, order.health, reading, order.clock)
        snapshot = await order.prices.curve(order.args.mint)
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:
        log.warning("curve admission failed")
        return _tool_error(order.verb, "curve_stale", _STALE)
    if snapshot is None:
        return _tool_error(order.verb, "curve_stale", _STALE)
    return reading


def _approval_refusal(order: _Order) -> int | None:
    """Refuse a missing or non-matching approval before any tool runs."""
    args = order.args
    record = _load_approval(str(args.approval_id))
    if record is None:
        return _tool_error(
            order.verb, "approval_missing", "no unconsumed approval for the presented id"
        )
    request = OrderRequest(
        ticket_id=args.ticket,
        mint=args.mint,
        side=Side(args.cmd),
        decision_id=_MATCH_DECISION,
        size_lamports=order.lamports,
        max_slippage_bps=args.slippage_bps,
        approval_id=args.approval_id,
        correlation_id="desk",
    )
    if record.matches(request):
        return None
    return _tool_error(order.verb, "approval_mismatch", "approval does not bind this order")


def _load_approval(approval_id: str) -> ApprovalRecord | None:
    """The latest unconsumed approval with this id, or None when it cannot bind."""
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        payload = _latest_payload(store, approval_id)
        if payload is None or bool(payload.get("consumed", False)):
            return None
        if not signed_payload_trusted(payload, now=_utc_now(), store=store):
            return None
    finally:
        store.close()
    try:
        return _record_from(approval_id, payload)
    except ValueError:
        return None


def _latest_payload(store: LedgerStore, approval_id: str) -> dict[str, Any] | None:
    latest: dict[str, Any] | None = None
    for event in store.read(limit=None):
        if event["type"] != "ApprovalRecorded":
            continue
        payload = event["payload"]
        if isinstance(payload, dict) and str(payload.get("id", "")) == approval_id:
            latest = payload
    return latest


def _record_from(approval_id: str, payload: dict[str, Any]) -> ApprovalRecord:
    return ApprovalRecord(
        id=approval_id,
        kind=payload.get("kind", ""),
        ticket_id=payload.get("ticket_id") or None,
        mint=payload.get("mint") or None,
        size_lamports=payload.get("size_lamports") or None,
        token_units=payload.get("token_units") or None,
        max_slippage_bps=payload.get("max_slippage_bps") or None,
        exit_rule_id=payload.get("exit_rule_id") or None,
        approved_by=str(payload.get("approved_by", "")),
        raw_message=str(payload.get("raw_message", "")),
        at=datetime.fromisoformat(str(payload.get("at", ""))),
        consumed=False,
    )


async def _quote(order: _Order) -> str | int:
    args = order.args
    result = await _call(
        order.tools[0],
        {
            "input_mint": _WRAPPED_SOL,
            "output_mint": args.mint,
            "amount": order.lamports,
            "slippage_bps": args.slippage_bps,
        },
        order.verb,
    )
    if isinstance(result, int):
        return result
    quote_id = result.model_dump(mode="json").get("quote_id")
    if isinstance(quote_id, str) and quote_id:
        return quote_id
    return _tool_error(order.verb, "curve_unavailable", _CURVE_FAILED)


async def _simulate(order: _Order, quote_id: str) -> int | None:
    """Return None when the preview would fill. An int is the refusal."""
    args = order.args
    result = await _call(
        order.tools[1],
        {
            "ticket_id": args.ticket,
            "mint": args.mint,
            "side": args.cmd,
            "size_lamports": order.lamports,
            "slippage_bps": args.slippage_bps,
            "quote_id": quote_id,
        },
        order.verb,
    )
    if isinstance(result, int):
        return result
    dumped = result.model_dump(mode="json")
    if dumped.get("would_fill") is True:
        return None
    reason = str(dumped.get("rejection_reason") or "rejected")
    return _tool_error(order.verb, reason, f"simulate would not fill: {reason}")


async def _mark(order: _Order) -> int | None:
    """Mark held positions from the admitted curve so a sell is not data-stale."""
    adapter = order.adapter
    if adapter is None:
        return _tool_error(order.verb, "curve_unavailable", _CURVE_FAILED)
    try:
        await adapter.mark_open_positions(source="paper", correlation_id="desk")
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:
        log.warning("paper mark failed")
        return _tool_error(order.verb, "curve_stale", _STALE)
    return None


async def _place(order: _Order, quote_id: str) -> int:
    """Place once. Unknown and timeout both stop; neither calls the tool again."""
    args = order.args
    decision_id = IdFactory(order.clock, make_rng(order.settings.replay.seed)).ulid()
    result = await _call(
        order.tools[2],
        {
            "ticket_id": args.ticket,
            "mint": args.mint,
            "side": args.cmd,
            "decision_id": decision_id,
            "size_lamports": order.lamports,
            "max_slippage_bps": args.slippage_bps,
            "approval_id": args.approval_id,
            "quote_id": quote_id,
        },
        order.verb,
    )
    if isinstance(result, int):
        return result
    return _report(order.verb, result)


def _report(verb: str, placed: ToolOutput) -> int:
    dumped = placed.model_dump(mode="json")
    status = str(dumped.get("status", ""))
    if status == "unknown":
        return _unknown(verb)
    if status in ("filled", "partial"):
        body = {"ok": True, "status": status, "place": dumped}
        _say(sys.stdout, json.dumps(body))
        return EXIT_OK
    reason = str(dumped.get("reason") or "rejected")
    return _tool_error(verb, reason, f"paper order refused: {reason}")


async def _call(tool: Tool, fields: dict[str, Any], verb: str) -> ToolOutput | int:
    """Call one resolved tool once. Timeouts and unknown confirms do not retry."""
    try:
        payload = tool.spec.input_model(**fields)
    except ValidationError as exc:
        return _tool_error(verb, "invalid_arguments", str(exc.errors()[0]["msg"]))
    try:
        return await tool(payload)
    except OrderUnknownError:
        return _unknown(verb)
    except OrderRejectedError as exc:
        return _tool_error(verb, exc.reason, f"paper order refused: {exc.reason}")
    except PumpgrokError as exc:
        return _tool_error(verb, exc.code, exc.message)
    except TimeoutError:
        return _unknown(verb)


def _unknown(verb: str) -> int:
    _say(sys.stdout, json.dumps({"ok": False, "code": "unknown_result", "message": _UNKNOWN}))
    _say(sys.stderr, f"{verb} failed: {_UNKNOWN}")
    return EXIT_CONFIG
