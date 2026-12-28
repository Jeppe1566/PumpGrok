"""bundler_cluster fail-closed paths over committed launch fixtures.

CLEAR, CONDITIONAL and KILL each have a fixture. The cap path is built in
the test: a full signature page is the blind KILL, and committing a thousand
signatures would not make that fact clearer. MockTransport only.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import base64

import httpx
from launch_doubles import (
    BUYER_A,
    BUYER_B,
    CREATOR,
    CURVE,
    JITO,
    MINT,
    load_scenario,
    scenario_response,
)

from pumpgrok.replay.clock import FixtureClock
from pumpgrok.tools.onchain.curve_layout import encode_curve_fixture
from pumpgrok.tools.onchain.launch_block import (
    LaunchBlind,
    LaunchBuy,
    LaunchWindow,
    load_launch_window,
)
from pumpgrok.tools.onchain.rpc import RpcClient
from pumpgrok.tools.safety.checks.bundler import assess_bundler
from pumpgrok.tools.safety.score_report import ScoreReportIn, run_score_report

START = 1469918176.385
_ROOT = Path(__file__).resolve().parents[3]


def _buy(**overrides: object) -> LaunchBuy:
    fields: dict[str, object] = {
        "slot": 40,
        "slot_delta": 0,
        "tx_index": 1,
        "signature": "sig",
        "buyer": BUYER_A,
        "fee_payer": BUYER_A,
        "token_amount": 30_000_000_000,
        "jito_tip_accounts": frozenset(),
        "close_counterparties": frozenset(),
    }
    fields.update(overrides)
    return LaunchBuy(**fields)  # type: ignore[arg-type]


def _window(*buys: LaunchBuy, creators: frozenset[str] | None = None) -> LaunchWindow:
    return LaunchWindow(
        mint=MINT,
        curve_account=CURVE,
        supply=1_000_000_000_000,
        creation_signature="sigCreate",
        creation_slot=40,
        creator_ids=creators if creators is not None else frozenset({CREATOR}),
        buys=buys,
    )


def _report_handler(scenario: dict[str, object]):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        launch = scenario_response(scenario, method, params)  # type: ignore[arg-type]
        if launch is not None:
            return launch
        if method == "getAccountInfo" and params[1].get("encoding") == "jsonParsed":
            result = {
                "context": {"slot": 11},
                "value": {
                    "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                    "data": {
                        "parsed": {
                            "info": {
                                "mintAuthority": None,
                                "freezeAuthority": None,
                                "decimals": 6,
                                "supply": scenario["supply"],
                                "isInitialized": True,
                                "extensions": [],
                            }
                        }
                    },
                },
            }
        elif method == "getAccountInfo":
            raw = encode_curve_fixture(
                virtual_sol_reserves_lamports=30_000_000_000,
                virtual_token_reserves_units=1_000_000_000_000_000,
                real_sol_reserves_lamports=30_000_000_000,
                real_token_reserves_units=970_000_000_000_000,
                total_supply_units=1_000_000_000_000_000,
                complete=False,
            )
            result = {
                "context": {"slot": 7},
                "value": {
                    "data": [base64.b64encode(raw).decode("ascii"), "base64"],
                    "executable": False,
                    "lamports": 1,
                    "owner": "o",
                    "rentEpoch": 1,
                },
            }
        elif method == "getTokenLargestAccounts":
            result = {"value": [{"address": "A" * 44, "uiAmount": 1.0, "decimals": 6}]}
        elif method == "getSignaturesForAddress":
            result = [{"signature": "d1", "slot": 1, "err": None, "blockTime": 1}]
        else:
            raise AssertionError(f"unexpected method {method}")
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    return handler


async def _report(scenario: dict[str, object]) -> dict[str, object]:
    client = httpx.AsyncClient(transport=httpx.MockTransport(_report_handler(scenario)))
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1))
    try:
        return await run_score_report(
            ScoreReportIn(mint=MINT, curve_account=CURVE, creator=CREATOR), rpc
        )
    finally:
        await client.aclose()


async def test_clear_fixture_passes_and_stays_clear() -> None:
    out = await _report(load_scenario("bundler_clear"))
    status = {row["id"]: row["status"] for row in out["checks"]}  # type: ignore[index]
    assert status["bundler_cluster"] == "pass"
    assert out["verdict_recommendation"] == "CLEAR"
    assert out["score"] == 100


async def test_conditional_fixture_caps_a_clear_score() -> None:
    out = await _report(load_scenario("bundler_conditional"))
    status = {row["id"]: row["status"] for row in out["checks"]}  # type: ignore[index]
    assert status["bundler_cluster"] == "warn"
    assert out["score"] == 90
    assert out["verdict_recommendation"] == "CONDITIONAL"


async def test_kill_fixture_fails_closed_above_the_clear_line() -> None:
    out = await _report(load_scenario("bundler_kill"))
    status = {row["id"]: row["status"] for row in out["checks"]}  # type: ignore[index]
    assert status["bundler_cluster"] == "fail"
    assert out["score"] == 75
    assert out["verdict_recommendation"] == "KILL"


async def test_signature_cap_is_blind_and_kills() -> None:
    page = [{"signature": f"s{i}", "slot": 1000 - i, "err": None} for i in range(1000)]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method == "getTokenSupply":
            result = {"value": {"amount": "1000000000000", "decimals": 6}}
        elif method == "getSignaturesForAddress" and params[0] == MINT:
            result = page
        else:
            launch = scenario_response(load_scenario("bundler_clear"), method, params)
            if launch is not None and method != "getSignaturesForAddress":
                return launch
            if method == "getAccountInfo" and params[1].get("encoding") == "jsonParsed":
                result = {
                    "value": {
                        "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                        "data": {
                            "parsed": {
                                "info": {
                                    "mintAuthority": None,
                                    "freezeAuthority": None,
                                    "decimals": 6,
                                    "supply": "1000000000000",
                                    "isInitialized": True,
                                    "extensions": [],
                                }
                            }
                        },
                    }
                }
            elif method == "getAccountInfo":
                raw = encode_curve_fixture(
                    virtual_sol_reserves_lamports=30_000_000_000,
                    virtual_token_reserves_units=1_000_000_000_000_000,
                    real_sol_reserves_lamports=30_000_000_000,
                    real_token_reserves_units=970_000_000_000_000,
                    total_supply_units=1_000_000_000_000_000,
                    complete=False,
                )
                result = {
                    "value": {
                        "data": [base64.b64encode(raw).decode("ascii"), "base64"],
                        "lamports": 1,
                        "owner": "o",
                        "rentEpoch": 1,
                    }
                }
            elif method == "getTokenLargestAccounts":
                result = {"value": []}
            elif method == "getSignaturesForAddress":
                result = [{"signature": "d1", "slot": 1, "err": None}]
            else:
                raise AssertionError(method)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    out = await _report_with(handler)
    status = {row["id"]: row["status"] for row in out["checks"]}  # type: ignore[index]
    assert status["bundler_cluster"] == "blind"
    assert "cap" in next(row["reason"] for row in out["checks"] if row["id"] == "bundler_cluster")  # type: ignore[index]
    assert out["score"] == 100
    assert out["verdict_recommendation"] == "KILL"


async def _report_with(handler: object) -> dict[str, object]:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1))
    try:
        return await run_score_report(
            ScoreReportIn(mint=MINT, curve_account=CURVE, creator=CREATOR), rpc
        )
    finally:
        await client.aclose()


def test_shared_fee_payer_warns_between_the_thresholds() -> None:
    # 3% + 3% = 6, above the warn floor and below the fail floor.
    # The payer is not a creator, so this is not the creator-paid fail.
    payer = "P" * 44
    window = _window(
        _buy(signature="one", buyer=BUYER_A, fee_payer=payer, token_amount=30_000_000_000),
        _buy(
            signature="two",
            buyer=BUYER_B,
            fee_payer=payer,
            tx_index=3,
            token_amount=30_000_000_000,
        ),
    )
    row = assess_bundler(window)
    assert row.status == "warn"
    assert row.value is not None and str(row.value).startswith("shared_fee_payer")


def test_creator_paid_buy_fails_at_any_size() -> None:
    window = _window(_buy(buyer=BUYER_A, fee_payer=CREATOR, token_amount=1))
    assert assess_bundler(window).status == "fail"


def test_close_inside_a_buy_fails() -> None:
    window = _window(_buy(close_counterparties=frozenset({CREATOR})))
    row = assess_bundler(window)
    assert row.status == "fail"
    assert str(row.value).startswith("close_in_buy")


def test_jito_adjacent_fails_once_the_pair_clears_the_fail_floor() -> None:
    window = _window(
        _buy(tx_index=1, jito_tip_accounts=frozenset({JITO}), token_amount=60_000_000_000),
        _buy(
            tx_index=2,
            signature="other",
            buyer=BUYER_B,
            fee_payer=BUYER_B,
            jito_tip_accounts=frozenset({JITO}),
            token_amount=60_000_000_000,
        ),
    )
    assert assess_bundler(window).status == "fail"


def test_score_report_does_not_call_the_funder_trace() -> None:
    text = (_ROOT / "src/pumpgrok/tools/safety/score_report.py").read_text(encoding="utf-8")
    assert "funder_trace" not in text
    assert "trace_funding" not in text


async def test_supplied_creation_signature_skips_paging() -> None:
    scenario = load_scenario("bundler_clear")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen.append(body["method"])
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1))
    try:
        window = await load_launch_window(
            rpc, MINT, CURVE, creator=CREATOR, creation_signature="sigCreate"
        )
    finally:
        await client.aclose()
    assert isinstance(window, LaunchWindow)
    assert not isinstance(window, LaunchBlind)
    assert "getSignaturesForAddress" not in seen


def _json(result: object, *, error: int | None = None) -> httpx.Response:
    body: dict[str, object] = {"jsonrpc": "2.0", "id": 1}
    if error is None:
        body["result"] = result
    else:
        body["error"] = {"code": error, "message": "node"}
    return httpx.Response(200, json=body)


async def _load(handler: object) -> LaunchWindow | LaunchBlind:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1))
    try:
        return await load_launch_window(rpc, MINT, CURVE)
    finally:
        await client.aclose()


async def test_unreadable_supply_is_blind() -> None:
    window = await _load(lambda _request: _json({"value": None}))
    assert isinstance(window, LaunchBlind)
    assert window.reason == "token supply unreadable"


async def test_empty_signature_history_is_blind() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTokenSupply":
            return _json({"value": {"amount": "10", "decimals": 6}})
        return _json([])

    window = await _load(handler)
    assert isinstance(window, LaunchBlind)
    assert window.reason == "mint has no signatures"


async def test_block_error_that_is_not_a_skip_is_blind() -> None:
    scenario = load_scenario("bundler_clear")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getBlock":
            return _json(None, error=-32005)
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    window = await _load(handler)
    assert isinstance(window, LaunchBlind)
    assert window.reason == "launch block unreadable"


async def test_signature_that_is_not_a_create_is_blind() -> None:
    scenario = load_scenario("bundler_clear")
    txs = scenario["transactions"]
    assert isinstance(txs, list)
    txs[0]["transaction"]["message"]["instructions"] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1))
    try:
        window = await load_launch_window(rpc, MINT, CURVE, creation_signature="sigCreate")
    finally:
        await client.aclose()
    assert isinstance(window, LaunchBlind)
    assert "not a successful pump.fun create" in window.reason
