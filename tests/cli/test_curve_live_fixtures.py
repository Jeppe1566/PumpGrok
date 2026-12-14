"""Live mainnet bonding-curve fixtures (public account bytes, no secrets).

Captured 2026-12-14 with getAccountInfo base64 on api.mainnet-beta.solana.com.
Seeds are ["bonding-curve", mint] under program
6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P.

Open curves are 206 bytes. HEATSTREET, already complete, is 151 bytes.
The paper reader accepts that prefix. The shared 49-byte decoder still
refuses the longer buffer, because that file is owned by another seat and
the gate judges ownership from fork main. On the three
SOL-quoted curves, account lamports equal real quote reserves plus the
creator fee, the protocol fee and 1,696,720 lamports of rent, so the
reader's lamports check holds. STAMP's quote mint is an 8-decimal SPL
token, not native SOL: the curve account holds only rent, and real quote
units are not lamports. The check stays and refuses that account.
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
from solders.pubkey import Pubkey

from pumpgrok.cli import EXIT_CONFIG, main
from pumpgrok.core.approvals import parse_human_phrase, record_human_approval
from pumpgrok.core.ids import IdFactory
from pumpgrok.core.risk_budget import RiskBudget
from pumpgrok.datafeed.curve_reader import (
    CurveReadError,
    bonding_curve_address,
    curve_state_from_bytes,
    read_verified_curve,
)
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.ledger.tickets import allocate_ticket
from pumpgrok.replay.clock import WallClock, format_ts_utc
from pumpgrok.replay.rng import make_rng
from pumpgrok.tools.onchain.curve_layout import (
    CurveDecodeError,
    curve_price_sol_per_token,
    decode_curve_account,
)

pytestmark = pytest.mark.usefixtures("roster_operator_grants")

_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "curves"
_INITIAL_VIRTUAL_SOL = 30_000_000_000
_RENT_206 = 1_696_720
_CREATOR_FEE_OFFSET = 125
_PROTOCOL_FEE_OFFSET = 133
_QUOTE_MINT_OFFSET = 83
_STAMP_QUOTE_MINT = "A7bdiYdS5GjqGFtxf17ppRHtDKPkkRqbKtR27dxvQXaS"
_SOL_CURVES = ("nekomi", "earth", "temulun")
_API_KEY = "paper-rpc-header"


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


def _fixture(name: str) -> dict[str, object]:
    payload = json.loads((_DIR / f"{name}.json").read_text(encoding="ascii"))
    if not isinstance(payload, dict):
        raise AssertionError(name)
    return payload


def _raw(fixture: dict[str, object]) -> bytes:
    encoded = fixture["data_base64"]
    if not isinstance(encoded, str):
        raise AssertionError("data_base64")
    return base64.b64decode(encoded, validate=True)


def _u64(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset : offset + 8], "little")


def _value(fixture: dict[str, object]) -> dict[str, object]:
    return {
        "data": [fixture["data_base64"], "base64"],
        "executable": fixture["executable"],
        "lamports": fixture["lamports"],
        "owner": fixture["owner"],
        "rentEpoch": 0,
    }


class _Rpc:
    def __init__(self, result: object) -> None:
        self._result = result

    async def call(self, _method: str, _params: list[object]) -> object:
        return self._result


def _read(fixture: dict[str, object]) -> object:
    slot = fixture["slot"]
    result = {"context": {"slot": slot}, "value": _value(fixture)}
    return _Rpc(result)


def _mint(fixture: dict[str, object]) -> str:
    mint = fixture["mint"]
    if not isinstance(mint, str):
        raise AssertionError("mint")
    return mint


@pytest.mark.parametrize("name", [*_SOL_CURVES, "stamp", "heatstreet"])
def test_fixture_address_matches_the_bonding_curve_pda(name: str) -> None:
    fixture = _fixture(name)
    assert fixture["curve"] == bonding_curve_address(_mint(fixture))
    raw = _raw(fixture)
    assert len(raw) == fixture["data_len"]
    assert raw[:8].hex() == "17b7f83760d8ac60"


@pytest.mark.parametrize("name", _SOL_CURVES)
def test_sol_curves_decode_and_lamports_cover_real_quote(name: str) -> None:
    fixture = _fixture(name)
    raw = _raw(fixture)
    state = curve_state_from_bytes(raw)

    assert len(raw) == 206
    assert state.complete is False
    assert state.total_supply_units == 1_000_000_000_000_000
    assert state.virtual_sol_reserves_lamports - state.real_sol_reserves_lamports == (
        _INITIAL_VIRTUAL_SOL
    )
    assert raw[_QUOTE_MINT_OFFSET : _QUOTE_MINT_OFFSET + 32] == bytes(32)
    lamports = fixture["lamports"]
    assert isinstance(lamports, int)
    covered = (
        state.real_sol_reserves_lamports
        + _u64(raw, _CREATOR_FEE_OFFSET)
        + _u64(raw, _PROTOCOL_FEE_OFFSET)
        + _RENT_206
    )
    assert lamports == covered
    assert state.real_sol_reserves_lamports <= lamports
    assert curve_price_sol_per_token(state) > 0


def test_stamp_quote_is_not_sol_and_the_prefix_reader_refuses() -> None:
    fixture = _fixture("stamp")
    raw = _raw(fixture)
    lamports = fixture["lamports"]
    real_quote = _u64(raw, 32)

    assert len(raw) == 206
    assert raw[48] == 0
    assert real_quote == 379_974_883
    assert isinstance(lamports, int)
    assert lamports == _RENT_206
    assert real_quote > lamports
    assert str(Pubkey.from_bytes(raw[_QUOTE_MINT_OFFSET : _QUOTE_MINT_OFFSET + 32])) == (
        _STAMP_QUOTE_MINT
    )
    with pytest.raises(CurveDecodeError, match="not native SOL"):
        curve_state_from_bytes(raw)


async def test_reader_refuses_the_stamp_quote() -> None:
    fixture = _fixture("stamp")

    with pytest.raises(CurveReadError) as caught:
        await read_verified_curve(_read(fixture), _mint(fixture))  # type: ignore[arg-type]

    assert caught.value.code == "curve_inconsistent"


def test_heatstreet_decodes_complete_with_zeroed_reserves() -> None:
    fixture = _fixture("heatstreet")
    state = curve_state_from_bytes(_raw(fixture))

    assert fixture["data_len"] == 151
    assert state.complete is True
    assert state.virtual_sol_reserves_lamports == 0
    assert state.virtual_token_reserves_units == 0
    assert state.real_sol_reserves_lamports == 0
    assert state.total_supply_units == 1_000_000_000_000_000


@pytest.mark.parametrize("name", _SOL_CURVES)
async def test_reader_admits_sol_quoted_live_curves(name: str) -> None:
    fixture = _fixture(name)
    reading = await read_verified_curve(_read(fixture), _mint(fixture))  # type: ignore[arg-type]

    assert reading.complete is False
    assert reading.lamports == fixture["lamports"]
    assert reading.real_sol_lamports <= reading.lamports
    assert reading.virtual_sol_lamports - reading.real_sol_lamports == _INITIAL_VIRTUAL_SOL


@pytest.mark.parametrize("length", [0, 50, 150, 166, 205])
def test_unknown_sizes_of_a_live_account_are_refused(length: int) -> None:
    raw = _raw(_fixture("nekomi"))[:length]

    with pytest.raises(CurveDecodeError):
        curve_state_from_bytes(raw)


def test_garbage_discriminator_on_a_live_account_is_refused() -> None:
    raw = bytearray(_raw(_fixture("nekomi")))
    raw[0:8] = b"\x00" * 8

    with pytest.raises(CurveDecodeError, match="discriminator"):
        curve_state_from_bytes(bytes(raw))


def test_shared_decoder_still_refuses_a_206_byte_account() -> None:
    """curve_layout stays on the 49-byte account. The paper reader accepts the prefix."""
    with pytest.raises(CurveDecodeError, match="unsupported curve account size 206"):
        decode_curve_account(_raw(_fixture("nekomi")))


def _mock_rpc(monkeypatch: pytest.MonkeyPatch, fixture: dict[str, object]) -> None:
    mint = _mint(fixture)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "getAccountInfo"
        assert body["params"][0] == bonding_curve_address(mint)
        result = {"context": {"slot": fixture["slot"]}, "value": _value(fixture)}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    transport = httpx.MockTransport(handler)
    real = httpx.AsyncClient

    def factory(*_args: object, **kwargs: object) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real(**kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(httpx, "AsyncClient", factory)


def _seed(tmp_path: Path, mint: str) -> tuple[str, str]:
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
            seat="bot-04-sniper",
            title="lead",
        )
        approval_id = f"apr-{IdFactory(clock, make_rng()).ulid()}"
        record = parse_human_phrase(
            f"approve {ticket_id} {mint} 0.2 100",
            kind="human_buy",
            by="human:alice",
            approval_id=approval_id,
            at=datetime.fromtimestamp(clock.now(), UTC),
        )
        record_human_approval(store, record, ts_utc=ts_utc, source="paper", correlation_id="t")
    finally:
        store.close()
    return ticket_id, approval_id


def _argv(mint: str, ticket_id: str, approval_id: str) -> list[str]:
    return [
        "paper",
        "buy",
        "--ticket",
        ticket_id,
        "--mint",
        mint,
        "--size-sol",
        "0.2",
        "--slippage-bps",
        "100",
        "--approval-id",
        approval_id,
        "--seat",
        "bot-04-sniper",
    ]


def _kinds(tmp_path: Path) -> list[str]:
    store = LedgerStore(str(tmp_path / "var" / "ledger.sqlite"))
    try:
        return [str(event["type"]) for event in store.read(limit=10000)]
    finally:
        store.close()


def test_paper_buy_fills_once_from_the_nekomi_curve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    fixture = _fixture("nekomi")
    _mock_rpc(monkeypatch, fixture)
    mint = _mint(fixture)
    ticket_id, approval_id = _seed(tmp_path, mint)
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", _API_KEY)
    code = main(_argv(mint, ticket_id, approval_id))
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert code == 0
    assert payload["ok"] is True
    assert payload["status"] == "filled"
    assert _API_KEY not in captured.out
    assert _API_KEY not in captured.err
    assert _kinds(tmp_path).count("OrderPlaced") == 1
    assert _kinds(tmp_path).count("FillRecorded") == 1


def test_heatstreet_paper_buy_refuses_as_complete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    fixture = _fixture("heatstreet")
    _mock_rpc(monkeypatch, fixture)
    mint = _mint(fixture)
    ticket_id, approval_id = _seed(tmp_path, mint)
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", _API_KEY)
    code = main(_argv(mint, ticket_id, approval_id))
    payload = json.loads(capsys.readouterr().out)

    assert code == EXIT_CONFIG
    assert payload["code"] == "curve_complete"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_truncated_live_curve_refuses_the_buy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    fixture = dict(_fixture("nekomi"))
    raw = _raw(fixture)[:80]
    fixture["data_base64"] = base64.b64encode(raw).decode("ascii")
    fixture["data_len"] = len(raw)
    _mock_rpc(monkeypatch, fixture)
    mint = _mint(fixture)
    ticket_id, approval_id = _seed(tmp_path, mint)
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", _API_KEY)
    code = main(_argv(mint, ticket_id, approval_id))
    payload = json.loads(capsys.readouterr().out)

    assert code == EXIT_CONFIG
    assert payload["code"] == "curve_inconsistent"
    assert "OrderPlaced" not in _kinds(tmp_path)


def test_wrong_seat_refuses_before_the_curve_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500)

    transport = httpx.MockTransport(handler)
    real = httpx.AsyncClient

    def factory(*_args: object, **kwargs: object) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real(**kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    fixture = _fixture("nekomi")
    mint = _mint(fixture)
    ticket_id, approval_id = _seed(tmp_path, mint)
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", _API_KEY)
    buy = _argv(mint, ticket_id, approval_id)
    buy[-1] = "bot-06-exit"
    code = main(buy)
    payload = json.loads(capsys.readouterr().out)

    assert code == EXIT_CONFIG
    assert payload["code"] == "seat_may_trade"
    assert calls["n"] == 0
    sell_ticket, sell_approval = _seed(tmp_path, mint)
    sell = _argv(mint, sell_ticket, sell_approval)
    sell[1] = "sell"
    sell[-1] = "bot-04-sniper"
    code = main(sell)
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_CONFIG
    assert payload["code"] == "seat_may_trade"
    assert calls["n"] == 0
    assert "OrderPlaced" not in _kinds(tmp_path)
