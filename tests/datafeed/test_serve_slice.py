"""Live-serve slice accounting: refused buys and closed positions release capital."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pumpgrok.core.errors import OrderRejectedError, OrderUnknownError
from pumpgrok.datafeed import feed_loop
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.replay.clock import FixtureClock
from pumpgrok.strategies.allocation import Allocation, AllocationError
from pumpgrok.strategies.base import Intent
from pumpgrok.supervisor.intent_router import IntentRouter, RouteResult

_SIZE = 200_000_000
_SLICE = 10_000_000_000
_MINT = "MintA11111111111111111111111111111111111"


def _buy() -> Intent:
    return Intent(
        strategy_id="momentum_breakout",
        side="buy",
        mint=_MINT,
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


def _notes(store: LedgerStore) -> list[str]:
    texts: list[str] = []
    for row in store.read(types=["JournalNote"], limit=None):
        payload = row.get("payload")
        if isinstance(payload, dict):
            texts.append(str(payload.get("text", "")))
    return texts


def _reject(reason: str) -> OrderRejectedError:
    return OrderRejectedError(reason, f"{reason} in test", stage="ACCEPTED")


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
        raise _reject("slippage_exceeded")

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
        raise _reject("breaker_open")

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


@pytest.mark.parametrize("reason", ["slippage_exceeded", "data_stale", "breaker_open"])
async def test_proven_rejections_refund_the_slice(tmp_path: Path, reason: str) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)

    async def reject(_intent: Intent) -> RouteResult:
        raise _reject(reason)

    desk = _desk(tmp_path, SimpleNamespace(route=reject), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE
        assert any("place rejected" in text for text in _notes(desk.store))
    finally:
        desk.store.close()


async def test_unknown_confirmation_timeout_keeps_the_slice_reserved(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)

    async def unknown(_intent: Intent) -> RouteResult:
        raise OrderUnknownError(
            "confirmation_timeout",
            "order_id=test outcome UNKNOWN; never retried",
            stage="CONFIRMING",
        )

    desk = _desk(tmp_path, SimpleNamespace(route=unknown), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
        notes = _notes(desk.store)
        assert any("UNKNOWN" in text and "confirmation_timeout" in text for text in notes)
        assert not any("place failed" in text for text in notes)
        tight = Allocation(_SIZE, {"momentum_breakout": _SIZE})
        tight.spend("momentum_breakout", _SIZE)
        unknown_dir = tmp_path / "tight-unknown"
        unknown_dir.mkdir()
        tight_desk = _desk(unknown_dir, SimpleNamespace(route=unknown), tight)
        try:
            await feed_loop._route_intents(tight_desk, [_buy()])  # type: ignore[arg-type]
            with pytest.raises(AllocationError, match="over-slice spend"):
                tight.spend("momentum_breakout", _SIZE)
        finally:
            tight_desk.store.close()
    finally:
        desk.store.close()


async def test_in_flight_keeps_the_slice_reserved(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)

    async def inflight(_intent: Intent) -> RouteResult:
        raise OrderRejectedError("in_flight", "prior attempt recorded no outcome", stage="ACCEPTED")

    desk = _desk(tmp_path, SimpleNamespace(route=inflight), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
        notes = _notes(desk.store)
        assert any("UNKNOWN" in text and "in_flight" in text for text in notes)
        tight = Allocation(_SIZE, {"momentum_breakout": _SIZE})
        tight.spend("momentum_breakout", _SIZE)
        inflight_dir = tmp_path / "tight-inflight"
        inflight_dir.mkdir()
        tight_desk = _desk(inflight_dir, SimpleNamespace(route=inflight), tight)
        try:
            await feed_loop._route_intents(tight_desk, [_buy()])  # type: ignore[arg-type]
            with pytest.raises(AllocationError, match="over-slice spend"):
                tight.spend("momentum_breakout", _SIZE)
        finally:
            tight_desk.store.close()
    finally:
        desk.store.close()


async def test_unexpected_exception_keeps_the_slice_reserved(tmp_path: Path) -> None:
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})
    allocation.spend("momentum_breakout", _SIZE)

    async def boom(_intent: Intent) -> RouteResult:
        raise RuntimeError("socket reset")

    desk = _desk(tmp_path, SimpleNamespace(route=boom), allocation)
    try:
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
        notes = _notes(desk.store)
        assert any("UNKNOWN" in text and "socket reset" in text for text in notes)
        assert not any("place failed" in text for text in notes)
    finally:
        desk.store.close()


async def test_real_router_unknown_and_inflight_keep_the_slice(tmp_path: Path) -> None:
    """The live serve path uses IntentRouter; adapter errors surface through it."""
    clock = FixtureClock(1_767_225_600.0)
    store = LedgerStore(tmp_path / "ledger.sqlite")
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})

    async def place_unknown(_request: object) -> None:
        raise OrderUnknownError(
            "confirmation_timeout",
            "order_id=router outcome UNKNOWN; never retried",
            stage="CONFIRMING",
        )

    router = IntentRouter(
        store=store, place=place_unknown, clock=clock, autonomy="autonomous-paper"
    )
    desk = SimpleNamespace(store=store, clock=clock, router=router, allocation=allocation)
    try:
        allocation.spend("momentum_breakout", _SIZE)
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - _SIZE
        assert any("UNKNOWN" in text for text in _notes(store))

        async def place_inflight(_request: object) -> None:
            raise OrderRejectedError(
                "in_flight", "prior attempt recorded no outcome", stage="ACCEPTED"
            )

        desk.router = IntentRouter(
            store=store, place=place_inflight, clock=clock, autonomy="autonomous-paper"
        )
        clock.advance_to(clock.now() + 1.0)
        allocation.spend("momentum_breakout", _SIZE)
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE - (2 * _SIZE)
        assert any("in_flight" in text for text in _notes(store))
    finally:
        store.close()


async def test_real_router_refusal_and_proven_reject_refund(tmp_path: Path) -> None:
    clock = FixtureClock(1_767_225_600.0)
    store = LedgerStore(tmp_path / "ledger.sqlite")
    allocation = Allocation(_SLICE, {"momentum_breakout": _SLICE})

    async def never_place(_request: object) -> None:
        raise AssertionError("manual-ticket must not place")

    refused = IntentRouter(store=store, place=never_place, clock=clock, autonomy="manual-ticket")
    desk = SimpleNamespace(store=store, clock=clock, router=refused, allocation=allocation)
    try:
        allocation.spend("momentum_breakout", _SIZE)
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE

        async def place_stale(_request: object) -> None:
            raise _reject("data_stale")

        desk.router = IntentRouter(
            store=store, place=place_stale, clock=clock, autonomy="autonomous-paper"
        )
        clock.advance_to(clock.now() + 1.0)
        allocation.spend("momentum_breakout", _SIZE)
        await feed_loop._route_intents(desk, [_buy()])  # type: ignore[arg-type]
        assert allocation.available("momentum_breakout") == _SLICE
    finally:
        store.close()
