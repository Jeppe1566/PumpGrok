"""Live-serve slice accounting: refused buys and closed positions release capital."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pumpgrok.datafeed import feed_loop
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.replay.clock import FixtureClock
from pumpgrok.strategies.allocation import Allocation, AllocationError
from pumpgrok.strategies.base import Intent
from pumpgrok.supervisor.intent_router import RouteResult

_SIZE = 200_000_000
_SLICE = 10_000_000_000


def _buy() -> Intent:
    return Intent(
        strategy_id="momentum_breakout",
        side="buy",
        mint="MintA",
        size_lamports=_SIZE,
        reason="test",
    )


def _desk(tmp_path: Path, router: Any, allocation: Allocation) -> SimpleNamespace:
    return SimpleNamespace(
        store=LedgerStore(tmp_path / "ledger.sqlite"),
        clock=FixtureClock(1_767_225_600.0),
        router=router,
        allocation=allocation,
    )


async def test_refused_buy_releases_the_reserved_slice(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)

    async def refuse(intent: Intent) -> RouteResult:
        return RouteResult(status="refused", strategy_id=intent.strategy_id, reason="manual")

    desk = _desk(tmp_path, SimpleNamespace(route=refuse), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE
    finally:
        desk.store.close()


async def test_rejected_buy_releases_the_reserved_slice(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)

    async def reject(_intent: Intent) -> RouteResult:
        raise RuntimeError("slippage_exceeded")

    desk = _desk(tmp_path, SimpleNamespace(route=reject), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE
        allocation.spend("momentum_breakout", _SIZE)
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
    finally:
        desk.store.close()


async def test_fifty_rejected_buys_do_not_exhaust_the_slice(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})

    async def reject(_intent: Intent) -> RouteResult:
        raise RuntimeError("breaker_open")

    desk = _desk(tmp_path, SimpleNamespace(route=reject), allocation)
    try:
        for step in range(50):
            desk.clock.advance_to(desk.clock.now() + 1.0 + step)
            allocation.spend("momentum_breakout", _SIZE)
            await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE
        allocation.spend("momentum_breakout", _SIZE)
    finally:
        desk.store.close()


async def test_placed_buy_holds_the_slice_until_the_position_closes(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)
    held: dict[str, tuple[str, int]] = {}

    async def place(intent: Intent) -> RouteResult:
        return RouteResult(
            status="placed",
            strategy_id=intent.strategy_id,
            ticket_id="SOL-20261226-001",
        )

    desk = _desk(tmp_path, SimpleNamespace(route=place), allocation)
    open_tickets = {"SOL-20261226-001"}

    async def positions() -> list[SimpleNamespace]:
        return [SimpleNamespace(ticket_id=ticket) for ticket in open_tickets]

    root = SimpleNamespace(adapter=SimpleNamespace(positions=positions))
    try:
        await feed_loop._route_intents(desk, [_buy()], held)  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
        await feed_loop._release_closed_buys(desk, root, held)  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
        open_tickets.clear()
        await feed_loop._release_closed_buys(desk, root, held)  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE
        assert held == {}
    finally:
        desk.store.close()


async def test_open_exposure_still_respects_the_slice_cap(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SIZE})
    allocation.spend("momentum_breakout", _SIZE)

    async def place(intent: Intent) -> RouteResult:
        return RouteResult(
            status="placed",
            strategy_id=intent.strategy_id,
            ticket_id="SOL-20261226-002",
        )

    desk = _desk(tmp_path, SimpleNamespace(route=place), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == 0
        with pytest.raises(AllocationError, match="over-slice spend"):
            allocation.spend("momentum_breakout", _SIZE)
    finally:
        desk.store.close()
