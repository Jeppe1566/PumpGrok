"""Cover the paper-trade refusal branches that the filled path does not hit."""

from __future__ import annotations

from pathlib import Path

import pytest

from pumpgrok.cli import EXIT_CONFIG, main
from pumpgrok.cli.errors import UsageError
from pumpgrok.cli.paper_trade import _call, _mark, _Order, _quote, _simulate
from pumpgrok.cli.wiring import _tools_entry
from pumpgrok.config.settings import load_settings
from pumpgrok.core.errors import OrderRejectedError, OrderUnknownError, PermissionDenied
from pumpgrok.datafeed.price import LivePriceSource
from pumpgrok.events.sources import SourceSupervisor
from pumpgrok.execution.paper_adapter.models import CurveSnapshot
from pumpgrok.replay.clock import WallClock
from pumpgrok.replay.rng import make_rng
from pumpgrok.tools import ReservesCache, _CachingPriceSource, build_operator_registry
from pumpgrok.tools.exec.quote import QUOTE_SPEC
from pumpgrok.tools.exec.simulate import SIMULATE_SPEC

MINT = "So11111111111111111111111111111111111111112"


class _Out:
    def __init__(self, body: dict[str, object]) -> None:
        self._body = body

    def model_dump(self, mode: str = "json") -> dict[str, object]:
        return self._body


class _Tool:
    def __init__(self, spec: object, behavior: object) -> None:
        self.spec = spec
        self._behavior = behavior

    async def __call__(self, payload: object) -> object:
        result = self._behavior
        if isinstance(result, BaseException):
            raise result
        if callable(result):
            return result(payload)
        return result


def _order(adapter: object) -> _Order:
    return _Order(
        tools=[],
        args=None,
        settings=None,  # type: ignore[arg-type]
        prices=None,  # type: ignore[arg-type]
        health=None,  # type: ignore[arg-type]
        clock=WallClock(),
        adapter=adapter,  # type: ignore[arg-type]
        lamports=1,
        verb="paper buy",
    )


async def test_call_maps_validation_unknown_and_pumpgrok_errors() -> None:
    missing = _Tool(QUOTE_SPEC, _Out({}))
    code = await _call(missing, {}, "paper buy")  # type: ignore[arg-type]
    assert code == EXIT_CONFIG

    unknown = _Tool(
        QUOTE_SPEC,
        OrderUnknownError("confirmation_timeout", "late", stage="CONFIRMING"),
    )
    fields = {
        "input_mint": MINT,
        "output_mint": MINT,
        "amount": 1,
        "slippage_bps": 100,
    }
    code = await _call(unknown, fields, "paper buy")  # type: ignore[arg-type]
    assert code == EXIT_CONFIG

    denied = _Tool(QUOTE_SPEC, PermissionDenied("no", tool="exec.quote", bot="bot-04-sniper"))
    code = await _call(denied, fields, "paper buy")  # type: ignore[arg-type]
    assert code == EXIT_CONFIG


async def test_quote_without_an_id_and_simulate_refusal() -> None:
    quote = _Tool(QUOTE_SPEC, _Out({"quote_id": ""}))
    order = _order(None)
    order.tools = [quote]  # type: ignore[list-item]
    order.args = type(
        "A", (), {"mint": MINT, "slippage_bps": 100, "cmd": "buy", "ticket": "SOL-20260101-001"}
    )()
    order.lamports = 1
    assert await _quote(order) == EXIT_CONFIG

    sim = _Tool(
        SIMULATE_SPEC,
        OrderRejectedError("no_reserves", "none", stage="ACCEPTED"),
    )
    order.tools = [quote, sim]  # type: ignore[list-item]
    refused = await _simulate(order, "q")
    assert refused == EXIT_CONFIG


async def test_mark_without_an_adapter_and_a_cancelled_mark() -> None:
    assert await _mark(_order(None)) == EXIT_CONFIG

    class _Cancel:
        async def mark_open_positions(self, **_kwargs: object) -> None:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        await _mark(_order(_Cancel()))


def test_hidden_tools_verb_rejects_bad_argv() -> None:
    with pytest.raises(UsageError):
        _tools_entry([])
    assert _tools_entry(["--help"]) == 0
    with pytest.raises(UsageError):
        _tools_entry(["-x"])
    with pytest.raises(UsageError):
        _tools_entry(["exec.quote", "extra"])


def test_unknown_seat_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["state", "status", "--seat", "not-a-seat"]) == EXIT_CONFIG
    assert "unknown seat" in capsys.readouterr().err


def test_registry_refuses_mixed_price_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    settings = load_settings()
    clock = WallClock()
    health = SourceSupervisor(clock, make_rng(1), path=tmp_path / "cursor.sqlite")
    try:
        prices = LivePriceSource(clock=clock, health=health, max_age_s=10.0, max_observations=4)
        common = {
            "data_dir": tmp_path / "desk",
            "repo_root": Path("."),
            "settings": settings,
            "clock": clock,
        }
        with pytest.raises(ValueError, match="not both"):
            build_operator_registry(**common, replay=object(), price_source=object())  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="live source alone"):
            build_operator_registry(
                **common,
                live_source=prices,
                price_source=object(),  # type: ignore[arg-type]
            )
    finally:
        health.close()


async def test_caching_price_source_stores_and_skips_a_miss() -> None:
    cache = ReservesCache(capacity=2)
    empty = _CachingPriceSource(None, cache)
    assert await empty.curve(MINT) is None

    class _Inner:
        async def curve(self, mint: str) -> CurveSnapshot:
            return CurveSnapshot(mint=mint, s_lamports=5, t_units=7, source="rpc", ts=1.0)

    wrapped = _CachingPriceSource(_Inner(), cache)  # type: ignore[arg-type]
    snapshot = await wrapped.curve(MINT)
    assert snapshot is not None
    assert cache.get(MINT) == (5, 7)
