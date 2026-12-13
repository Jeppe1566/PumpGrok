"""CLI paper buy/sell priced from a verified bonding-curve read. No network.

The RPC client is an httpx.MockTransport. Fills are asserted from the ledger.
"""

from __future__ import annotations

import base64
import json
import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr
from solders.pubkey import Pubkey

from pumpgrok.cli import EXIT_CONFIG, EXIT_LIVE, main
from pumpgrok.core.approvals import parse_human_phrase, record_human_approval
from pumpgrok.core.ids import IdFactory
from pumpgrok.core.risk_budget import RiskBudget
from pumpgrok.datafeed import curve_reader
from pumpgrok.datafeed.curve_reader import (
    PUMP_PROGRAM_ID as READER_PROGRAM_ID,
)
from pumpgrok.datafeed.curve_reader import (
    CurveReadError,
    admit_verified_curve,
    bonding_curve_address,
    read_verified_curve,
)
from pumpgrok.datafeed.logs import PUMP_PROGRAM_ID
from pumpgrok.datafeed.price import LivePriceSource
from pumpgrok.events.sources import SourceSupervisor
from pumpgrok.execution import PaperAdapter
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.ledger.tickets import allocate_ticket
from pumpgrok.replay.clock import FixtureClock, WallClock, format_ts_utc
from pumpgrok.replay.rng import make_rng
from pumpgrok.tools.onchain.curve_layout import encode_curve_fixture
from pumpgrok.tools.onchain.rpc import RpcClient

pytestmark = pytest.mark.usefixtures("roster_operator_grants")

MINT = "So11111111111111111111111111111111111111112"
OTHER = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
API_KEY = "paper-rpc-header"
VSOL = 35_000_000_000
VTOK = 900_000_000_000_000
RSOL = 5_000_000_000
RTOK = 600_000_000_000_000
SUPPLY = 1_000_000_000_000_000
RENT = 2_039_280


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("PUMPGROK_") or "KEY" in name.upper():
            monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _root_handlers() -> Iterator[None]:
    root = logging.getLogger()
    level = root.level
    yield
    for handler in root.handlers[:]:
        root.removeHandler(handler)
    root.setLevel(level)


def _account(
    *,
    complete: bool = False,
    lamports: int | None = None,
    owner: str = PUMP_PROGRAM_ID,
    executable: bool = False,
    real_sol: int = RSOL,
    virtual_sol: int = VSOL,
    size: int = 49,
) -> dict[str, object]:
    raw = encode_curve_fixture(
        virtual_sol_reserves_lamports=virtual_sol,
        virtual_token_reserves_units=VTOK,
        real_sol_reserves_lamports=real_sol,
        real_token_reserves_units=RTOK,
        total_supply_units=SUPPLY,
        complete=complete,
        size=size,
    )
    return {
        "data": [base64.b64encode(raw).decode("ascii"), "base64"],
        "executable": executable,
        "lamports": RSOL + RENT if lamports is None else lamports,
        "owner": owner,
        "rentEpoch": 1,
    }


def _mock_rpc(
    monkeypatch: pytest.MonkeyPatch,
    account: dict[str, object] | None,
    *,
    headers: list[str | None],
    mint: str = MINT,
) -> None:
    """Serve one getAccountInfo. Records the x-api-key header, never the URL."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "getAccountInfo"
        assert body["params"][0] == bonding_curve_address(mint)
        headers.append(request.headers.get("x-api-key"))
        value = account
        result = {"context": {"slot": 42}, "value": value}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    transport = httpx.MockTransport(handler)
    real = httpx.AsyncClient

    def factory(*_args: object, **kwargs: object) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real(**kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(httpx, "AsyncClient", factory)


def _seed(tmp_path: Path, *, side: str, size_sol: str, mint: str = MINT) -> tuple[str, str]:
    seat = "bot-04-sniper" if side == "buy" else "bot-06-exit"
    kind = "human_buy" if side == "buy" else "human_sell"
    clock = WallClock()
    ts_utc = format_ts_utc(clock.now())
    store = LedgerStore(str(tmp_path / "var" / "ledger.sqlite"))
    try:
        if store.get_meta("initial_equity_lamports") is None:
            store.set_meta("initial_equity_lamports", str(RiskBudget().paper_equity_lamports))
        ticket_id = allocate_ticket(
            store,
            ts_utc=ts_utc,
            source="paper",
            correlation_id="t",
            seat=seat,
            title="lead",
        )
        approval_id = f"apr-{IdFactory(clock, make_rng()).ulid()}"
        record = parse_human_phrase(
            f"approve {ticket_id} {mint} {size_sol} 100",
            kind=kind,  # type: ignore[arg-type]
            by="human:alice",
            approval_id=approval_id,
            at=datetime.fromtimestamp(clock.now(), UTC),
        )
        record_human_approval(store, record, ts_utc=ts_utc, source="paper", correlation_id="t")
    finally:
        store.close()
    return ticket_id, approval_id


def _argv(
    side: str, ticket_id: str, approval_id: str, *, size_sol: str, mint: str = MINT
) -> list[str]:
    seat = "bot-04-sniper" if side == "buy" else "bot-06-exit"
    return [
        "paper",
        side,
        "--ticket",
        ticket_id,
        "--mint",
        mint,
        "--size-sol",
        size_sol,
        "--slippage-bps",
        "100",
        "--approval-id",
        approval_id,
        "--seat",
        seat,
    ]


def _events(tmp_path: Path) -> list[dict[str, object]]:
    store = LedgerStore(str(tmp_path / "var" / "ledger.sqlite"))
    try:
        return list(store.read(limit=10000))
    finally:
        store.close()


def _kinds(tmp_path: Path) -> list[str]:
    return [str(event["type"]) for event in _events(tmp_path)]


def test_bonding_curve_address_matches_solders() -> None:
    assert READER_PROGRAM_ID == PUMP_PROGRAM_ID
    program = Pubkey.from_string(PUMP_PROGRAM_ID)
    for mint in (MINT, OTHER):
        expect, _bump = Pubkey.find_program_address(
            [b"bonding-curve", bytes(Pubkey.from_string(mint))],
            program,
        )
        assert bonding_curve_address(mint) == str(expect)


async def test_reader_refuses_lamports_that_do_not_back_real_sol() -> None:
    clock = FixtureClock(start=1_700_000_000.0)
    rpc = _rpc(clock, _account(lamports=RSOL - 1, real_sol=RSOL))
    with pytest.raises(CurveReadError) as caught:
        await read_verified_curve(rpc, MINT)
    assert caught.value.code == "curve_inconsistent"
    assert API_KEY not in caught.value.message


async def test_reader_refuses_wrong_owner_and_extended_layout() -> None:
    clock = FixtureClock(start=1_700_000_000.0)
    wrong = _rpc(clock, _account(owner="11111111111111111111111111111111"))
    with pytest.raises(CurveReadError) as owner:
        await read_verified_curve(wrong, MINT)
    assert owner.value.code == "curve_inconsistent"
    extended = _rpc(clock, _account(size=166))
    with pytest.raises(CurveReadError) as layout:
        await read_verified_curve(extended, MINT)
    assert layout.value.code == "curve_inconsistent"


async def test_reader_sends_api_key_header_and_admits_a_fresh_curve(tmp_path: Path) -> None:
    clock = FixtureClock(start=1_700_000_000.0)
    seen: list[str | None] = []
    rpc = _rpc(clock, _account(), seen=seen, api_key=API_KEY)
    reading = await read_verified_curve(rpc, MINT)
    assert seen == [API_KEY]
    assert reading.real_sol_lamports == RSOL
    assert reading.complete is False
    health = SourceSupervisor(clock, make_rng(1), path=tmp_path / "reader-cursor.sqlite")
    try:
        prices = LivePriceSource(clock=clock, health=health, max_age_s=10.0, max_observations=4)
        admit_verified_curve(prices, health, reading, clock)
        assert await prices.curve(MINT) is not None
        clock.advance_to(clock.now() + 11.0)
        assert await prices.curve(MINT) is None
    finally:
        health.close()


def _rpc(
    clock: FixtureClock,
    account: dict[str, object] | None,
    *,
    seen: list[str | None] | None = None,
    api_key: str = "",
) -> RpcClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.headers.get("x-api-key"))
        result = {"context": {"slot": 7}, "value": account}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    key = SecretStr(api_key) if api_key else None
    return RpcClient(["https://rpc.invalid"], client, clock, make_rng(3), api_key=key)


def test_paper_buy_places_one_fill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    headers: list[str | None] = []
    _mock_rpc(monkeypatch, _account(), headers=headers)
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["ok"] is True
    assert payload["status"] == "filled"
    assert headers == [API_KEY]
    assert API_KEY not in captured.out
    assert API_KEY not in captured.err
    kinds = _kinds(tmp_path)
    assert kinds.count("OrderPlaced") == 1
    assert kinds.count("FillRecorded") == 1


def test_second_buy_does_not_send_again(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    flags = _argv("buy", ticket_id, approval_id, size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    assert main(flags) == 0
    capsys.readouterr()
    code = main(flags)
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "approval_missing"
    assert _kinds(tmp_path).count("FillRecorded") == 1
    assert _kinds(tmp_path).count("OrderPlaced") == 1


def test_mismatched_approval_refuses_before_an_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.1"))
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "approval_mismatch"
    assert "OrderPlaced" not in _kinds(tmp_path)
    assert "FillRecorded" not in _kinds(tmp_path)


def test_short_lamports_refuse_the_buy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(lamports=RSOL - 1), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "curve_inconsistent"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_complete_curve_refuses_a_buy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(complete=True), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "curve_complete"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_killswitch_refuses_the_buy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    latch = tmp_path / "var" / "desk"
    latch.mkdir(parents=True)
    (latch / "KILLSWITCH").write_text("halt the desk\n", encoding="utf-8")
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "kill_switch"
    assert "FillRecorded" not in _kinds(tmp_path)
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_trade_fraction_caps_the_fill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.5")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    assert main(_argv("buy", ticket_id, approval_id, size_sol="0.5")) == 0
    capsys.readouterr()
    fills = [event for event in _events(tmp_path) if event["type"] == "FillRecorded"]
    assert len(fills) == 1
    payload = fills[0]["payload"]
    assert isinstance(payload, dict)
    assert int(payload["filled_lamports"]) <= 200_000_000


def test_exit_buy_and_sniper_sell_do_not_fill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    buy_ticket, buy_approval = _seed(tmp_path, side="buy", size_sol="0.2")
    sell_ticket, sell_approval = _seed(tmp_path, side="sell", size_sol="0.1")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    buy_flags = _argv("buy", buy_ticket, buy_approval, size_sol="0.2")
    buy_flags[-1] = "bot-06-exit"
    sell_flags = _argv("sell", sell_ticket, sell_approval, size_sol="0.1")
    sell_flags[-1] = "bot-04-sniper"
    assert main(buy_flags) == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "seat_may_trade"
    assert main(sell_flags) == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "seat_may_trade"
    assert "FillRecorded" not in _kinds(tmp_path)


def test_sell_of_a_held_position_fills(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    buy_ticket, buy_approval = _seed(tmp_path, side="buy", size_sol="0.2")
    assert main(_argv("buy", buy_ticket, buy_approval, size_sol="0.2")) == 0
    capsys.readouterr()
    sell_ticket, sell_approval = _seed(tmp_path, side="sell", size_sol="0.1")
    code = main(_argv("sell", sell_ticket, sell_approval, size_sol="0.1"))
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["status"] == "filled"
    assert _kinds(tmp_path).count("FillRecorded") == 2
    assert _kinds(tmp_path).count("OrderPlaced") == 2


def test_unknown_confirmation_is_not_retried(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    original = WallClock.sleep

    async def _sleep(self: WallClock, seconds: float) -> None:
        if seconds >= 0.4:
            raise TimeoutError
        await original(self, seconds)

    monkeypatch.setattr(WallClock, "sleep", _sleep)
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    flags = _argv("buy", ticket_id, approval_id, size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(flags)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "unknown_result"
    assert "UNKNOWN RESULT" in payload["message"]
    assert "UNKNOWN RESULT" in captured.err
    assert _kinds(tmp_path).count("OrderPlaced") == 1
    assert "FillRecorded" not in _kinds(tmp_path)
    again = main(flags)
    body = json.loads(capsys.readouterr().out)
    assert again == EXIT_CONFIG
    assert body["code"] == "approval_missing"
    assert _kinds(tmp_path).count("OrderPlaced") == 1
    assert "FillRecorded" not in _kinds(tmp_path)


def test_live_mode_refuses_before_a_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "paper",
            "--mode",
            "live",
            "buy",
            "--ticket",
            "SOL-20260101-001",
            "--mint",
            MINT,
            "--size-sol",
            "0.2",
            "--slippage-bps",
            "100",
            "--approval-id",
            "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--seat",
            "bot-04-sniper",
        ]
    )
    assert code == EXIT_LIVE
    assert "live mode" in capsys.readouterr().err
    assert not (tmp_path / "var" / "ledger.sqlite").exists()


def test_slippage_zero_is_refused_before_a_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "paper",
            "buy",
            "--ticket",
            "SOL-20260101-001",
            "--mint",
            MINT,
            "--size-sol",
            "0.2",
            "--slippage-bps",
            "0",
            "--approval-id",
            "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--seat",
            "bot-04-sniper",
        ]
    )
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "invalid_arguments"


def test_missing_approval_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    _mock_rpc(monkeypatch, _account(), headers=[])
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(
        _argv(
            "buy",
            "SOL-20260101-001",
            "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV",
            size_sol="0.2",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "approval_missing"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_thin_curve_does_not_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    thin = _account(virtual_sol=1_000_000, real_sol=0, lamports=RENT)
    _mock_rpc(monkeypatch, thin, headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "below_liquidity_floor"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_mark_failure_does_not_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    async def _boom(self: PaperAdapter, **_kwargs: object) -> None:
        raise RuntimeError("mark broke")

    monkeypatch.setattr(PaperAdapter, "mark_open_positions", _boom)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "curve_stale"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_admission_failure_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("admit")

    monkeypatch.setattr("pumpgrok.cli.paper_trade.admit_verified_curve", _boom)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "curve_stale"


class _Rpc:
    def __init__(self, result: object) -> None:
        self._result = result

    async def call(self, _method: str, _params: list[object]) -> object:
        if isinstance(self._result, BaseException):
            raise self._result
        return self._result


async def test_reader_fail_closed_branches() -> None:
    with pytest.raises(KeyboardInterrupt):
        await read_verified_curve(_Rpc(KeyboardInterrupt()), MINT)  # type: ignore[arg-type]
    with pytest.raises(CurveReadError) as unavailable:
        await read_verified_curve(_Rpc(RuntimeError("down")), MINT)  # type: ignore[arg-type]
    assert unavailable.value.code == "curve_unavailable"
    with pytest.raises(CurveReadError) as missing:
        await read_verified_curve(_Rpc({"value": None}), MINT)  # type: ignore[arg-type]
    assert missing.value.code == "curve_unavailable"
    with pytest.raises(CurveReadError) as bad:
        await read_verified_curve(_Rpc(["nope"]), MINT)  # type: ignore[arg-type]
    assert bad.value.code == "curve_unavailable"
    with pytest.raises(CurveReadError) as shape:
        await read_verified_curve(_Rpc({"value": "nope"}), MINT)  # type: ignore[arg-type]
    assert shape.value.code == "curve_inconsistent"
    executable = _account(executable=True)
    with pytest.raises(CurveReadError):
        await read_verified_curve(_Rpc(_wrapped(executable)), MINT)  # type: ignore[arg-type]
    with pytest.raises(CurveReadError):
        await read_verified_curve(_Rpc(_wrapped(_account(lamports=True))), MINT)  # type: ignore[arg-type]
    inverted = _account(virtual_sol=1_000_000, real_sol=2_000_000, lamports=3_000_000)
    with pytest.raises(CurveReadError):
        await read_verified_curve(_Rpc(_wrapped(inverted)), MINT)  # type: ignore[arg-type]
    huge = _account(virtual_sol=251_000_000_000, real_sol=0, lamports=RENT)
    with pytest.raises(CurveReadError):
        await read_verified_curve(_Rpc(_wrapped(huge)), MINT)  # type: ignore[arg-type]
    with pytest.raises(CurveReadError):
        bonding_curve_address("not-a-mint")
    assert curve_reader._on_curve(b"\x01") is False
    assert curve_reader._on_curve(b"\xff" * 32) is False
    no_slot = _wrapped(_account())
    no_slot["context"] = {"slot": -1}
    reading = await read_verified_curve(_Rpc(no_slot), MINT)  # type: ignore[arg-type]
    assert reading.slot is None


def _wrapped(account: dict[str, object]) -> dict[str, object]:
    return {"context": {"slot": 1}, "value": account}


def test_oversized_trade_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "paper",
            "buy",
            "--ticket",
            "SOL-20260101-001",
            "--mint",
            MINT,
            "--size-sol",
            "11",
            "--slippage-bps",
            "100",
            "--approval-id",
            "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--seat",
            "bot-04-sniper",
        ]
    )
    assert code == EXIT_CONFIG
    assert "exceeds paper equity" in capsys.readouterr().err


def test_unbuilt_adapter_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    class _Other:
        pass

    monkeypatch.setattr("pumpgrok.cli.paper_trade.PaperAdapter", _Other)
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", "SOL-20260101-001", "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV", size_sol="0.2"))
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "curve_unavailable"


def test_quote_without_a_second_curve_read_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    real = LivePriceSource.curve
    seen = {"n": 0}

    async def _once(self: LivePriceSource, mint: str) -> object:
        seen["n"] += 1
        if seen["n"] > 1:
            return None
        return await real(self, mint)

    monkeypatch.setattr(LivePriceSource, "curve", _once)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "no_reserves"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_place_timeout_reports_unknown_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    async def _timeout(self: PaperAdapter, request: object, **_kwargs: object) -> object:
        raise TimeoutError

    monkeypatch.setattr(PaperAdapter, "place", _timeout)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    captured = capsys.readouterr()
    assert code == EXIT_CONFIG
    assert "UNKNOWN RESULT" in captured.out
    assert "FillRecorded" not in _kinds(tmp_path)


def test_stale_snapshot_and_corrupt_approval_refuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    async def _none(self: LivePriceSource, _mint: str) -> None:
        return None

    monkeypatch.setattr(LivePriceSource, "curve", _none)
    _mock_rpc(monkeypatch, _account(), headers=[])
    ticket_id, approval_id = _seed(tmp_path, side="buy", size_sol="0.2")
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "curve_stale"

    def _raise(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("pumpgrok.cli.paper_trade.admit_verified_curve", _raise)
    with pytest.raises(KeyboardInterrupt):
        main(_argv("buy", ticket_id, approval_id, size_sol="0.2"))


def test_corrupt_approval_row_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    approval_id = "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV"
    store = LedgerStore(str(tmp_path / "var" / "ledger.sqlite"))
    try:
        store.set_meta("initial_equity_lamports", str(RiskBudget().paper_equity_lamports))
        store.append(
            ts_utc=format_ts_utc(WallClock().now()),
            source="paper",
            correlation_id="t",
            idempotency_key=f"approval|{approval_id}",
            type="ApprovalRecorded",
            payload={
                "source": "paper",
                "id": approval_id,
                "kind": "nope",
                "approved_by": "human:alice",
                "at": format_ts_utc(WallClock().now()),
                "ticket_id": "SOL-20260101-001",
                "mint": MINT,
                "size_lamports": 200_000_000,
                "token_units": 0,
                "max_slippage_bps": 100,
                "exit_rule_id": "",
                "raw_message": "bad",
                "consumed": False,
            },
        )
    finally:
        store.close()
    _mock_rpc(monkeypatch, _account(), headers=[])
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", API_KEY)
    code = main(_argv("buy", "SOL-20260101-001", approval_id, size_sol="0.2"))
    assert code == EXIT_CONFIG
    assert json.loads(capsys.readouterr().out)["code"] == "approval_missing"


def test_reader_bounds_and_address_edges() -> None:
    tokens = encode_curve_fixture(
        virtual_sol_reserves_lamports=VSOL,
        virtual_token_reserves_units=1,
        real_sol_reserves_lamports=RSOL,
        real_token_reserves_units=2,
        total_supply_units=SUPPLY,
        complete=False,
    )
    account = _account()
    account["data"] = [base64.b64encode(tokens).decode("ascii"), "base64"]
    with pytest.raises(CurveReadError):
        curve_reader._verify_result(_wrapped(account), mint=MINT, address="x" * 32)
    huge_supply = encode_curve_fixture(
        virtual_sol_reserves_lamports=VSOL,
        virtual_token_reserves_units=VTOK,
        real_sol_reserves_lamports=RSOL,
        real_token_reserves_units=RTOK,
        total_supply_units=curve_reader._MAX_TOKEN_UNITS + 1,
        complete=False,
    )
    account["data"] = [base64.b64encode(huge_supply).decode("ascii"), "base64"]
    with pytest.raises(CurveReadError):
        curve_reader._verify_result(_wrapped(account), mint=MINT, address="x" * 32)
    assert curve_reader._slot_of("nope") is None
    assert curve_reader._b58encode(b"\x00\x01") == "12"
    with pytest.raises(CurveReadError):
        curve_reader._b58decode("2" * 32)
    original = curve_reader._on_curve
    curve_reader._on_curve = lambda _point: True  # type: ignore[method-assign]
    try:
        with pytest.raises(CurveReadError):
            bonding_curve_address(MINT)
    finally:
        curve_reader._on_curve = original
