"""Fail-closed branches of the launch reader and the unwired funder trace."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "safety"))

import httpx
import pytest
from launch_doubles import CREATOR, CURVE, MINT, load_scenario, scenario_response

from pumpgrok.core.errors import DataStale
from pumpgrok.replay.clock import FixtureClock
from pumpgrok.tools.onchain import funder_trace as ft
from pumpgrok.tools.onchain import launch_block as lb
from pumpgrok.tools.onchain.funder_trace import FunderLimits, trace_funding
from pumpgrok.tools.onchain.launch_block import LaunchBlind, load_launch_window
from pumpgrok.tools.onchain.rpc import RpcClient
from pumpgrok.tools.safety.score_report import ScoreReportIn, _read_launch

START = 1469918176.385
WALLET = "W" * 44
OTHER = "O" * 44


def _rpc(handler: object) -> tuple[RpcClient, httpx.AsyncClient]:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
    return (
        RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1)),
        client,
    )


def _ok(result: object) -> httpx.Response:
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})


def _ok_error() -> httpx.Response:
    body = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "down"}}
    return httpx.Response(200, json=body)


def test_account_keys_include_lookup_loads_and_ignore_junk() -> None:
    tx = {
        "transaction": {"message": {"accountKeys": ["plain", {"pubkey": "dict"}, {"nope": 1}, 5]}},
        "meta": {"loadedAddresses": {"writable": ["w", 1], "readonly": ["r"]}},
    }
    assert lb.account_keys(tx) == ["plain", "dict", "w", "r"]
    assert lb.account_keys({"transaction": "nope"}) == []
    assert lb._signature({"transaction": {"signatures": []}}) is None
    assert lb._b58decode("1") == b"\x00"
    with pytest.raises(ValueError):
        lb._b58decode("0")


def test_pump_instruction_decode_skips_junk_and_keeps_a_create() -> None:
    tx = {
        "transaction": {
            "message": {
                "accountKeys": [CREATOR, MINT],
                "instructions": [
                    {"programId": "other", "data": "52zoRTfx1nE", "accounts": [MINT]},
                    {"programId": lb.PUMP_PROGRAM_ID, "data": "", "accounts": []},
                    {"programId": lb.PUMP_PROGRAM_ID, "data": "0", "accounts": [0]},
                    {
                        "programId": lb.PUMP_PROGRAM_ID,
                        "data": "52zoRTfx1nE",
                        "accounts": [1, "x", 9],
                    },
                ],
            }
        },
        "meta": {"innerInstructions": [{"instructions": []}, "nope"]},
    }
    named = lb.pump_instructions(tx)
    assert named == [("create", [MINT, "x"])]


def test_token_row_and_close_map_reject_bad_rows() -> None:
    meta = {
        "preTokenBalances": [
            {"mint": "other", "owner": "z", "uiTokenAmount": {"amount": "1"}},
            {"mint": MINT, "owner": 1, "uiTokenAmount": {"amount": "1"}},
        ]
    }
    assert lb._token_amounts(meta, "preTokenBalances", MINT) is None
    assert lb._token_amounts({"preTokenBalances": "nope"}, "preTokenBalances", MINT) == {}
    tx = {
        "transaction": {
            "message": {
                "accountKeys": [WALLET],
                "instructions": [
                    {"parsed": "nope"},
                    {"parsed": {"type": "closeAccount", "info": "nope"}},
                    {
                        "parsed": {
                            "type": "closeAccount",
                            "info": {"destination": WALLET, "owner": WALLET},
                        }
                    },
                    {
                        "parsed": {
                            "type": "closeAccount",
                            "info": {"destination": OTHER, "multisigOwner": WALLET},
                        }
                    },
                ],
            }
        },
        "meta": {},
    }
    assert OTHER in lb._close_map(tx)


def test_inbounds_cover_create_account_delta_and_dust() -> None:
    created = {
        "meta": {
            "err": None,
            "preBalances": [5_000_000, 0],
            "postBalances": [3_000_000, 2_000_000],
        },
        "transaction": {
            "message": {
                "accountKeys": [OTHER, WALLET],
                "instructions": [
                    {
                        "program": "system",
                        "parsed": {
                            "type": "createAccount",
                            "info": {
                                "source": OTHER,
                                "newAccount": WALLET,
                                "lamports": 2_000_000,
                            },
                        },
                    }
                ],
            }
        },
    }
    assert ft._inbounds(created, WALLET, 1)[0].method == "create_account"
    dust = {
        "meta": {"err": None, "preBalances": [100, 0], "postBalances": [99, 1]},
        "transaction": {
            "message": {
                "accountKeys": [OTHER, WALLET],
                "instructions": [
                    {
                        "program": "system",
                        "parsed": {
                            "type": "transfer",
                            "info": {"source": OTHER, "destination": WALLET, "lamports": 1},
                        },
                    }
                ],
            }
        },
    }
    assert ft._inbounds(dust, WALLET, 1_000_000) == []
    assert ft._inbounds({"meta": {"err": "fail"}}, WALLET, 1) == []
    delta = {
        "meta": {"err": None, "preBalances": [5_000_000, 0], "postBalances": [0, 5_000_000]},
        "transaction": {"message": {"accountKeys": [OTHER, WALLET], "instructions": []}},
    }
    assert ft._inbounds(delta, WALLET, 1_000_000)[0].method == "balance_delta"
    same = {"source": WALLET, "destination": WALLET, "lamports": 5}
    flag = {"source": OTHER, "destination": WALLET, "lamports": True}
    assert ft._transfer_in(same, WALLET, "transfer") is None
    assert ft._transfer_in(flag, WALLET, "transfer") is None
    assert ft._close_in(created, {"destination": "nope"}, WALLET) is None
    self_close = {
        "meta": {"err": None, "preBalances": [1], "postBalances": [1]},
        "transaction": {"message": {"accountKeys": [WALLET], "instructions": []}},
    }
    assert ft._close_in(self_close, {"destination": WALLET, "owner": WALLET}, WALLET) is None


async def test_pager_follows_before(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lb, "SIGNATURE_PAGE_LIMIT", 2)
    scenario = load_scenario("bundler_clear")
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method == "getSignaturesForAddress" and params[0] == MINT:
            calls["n"] += 1
            if calls["n"] == 1:
                return _ok(
                    [
                        {"signature": "newer", "slot": 9, "err": None},
                        {"signature": "mid", "slot": 8, "err": None},
                    ]
                )
            return _ok([{"signature": "sigCreate", "slot": 7, "err": None}])
        if method == "getTransaction" and params[0] != "sigCreate":
            return _ok(
                {
                    "slot": 9,
                    "transaction": {"signatures": [params[0]], "message": {"accountKeys": []}},
                    "meta": {"err": None},
                }
            )
        response = scenario_response(scenario, method, params)
        if response is None:
            raise AssertionError(method)
        return response

    rpc, client = _rpc(handler)
    try:
        window = await load_launch_window(rpc, MINT, CURVE)
    finally:
        await client.aclose()
    assert not isinstance(window, LaunchBlind)
    assert window.creation_signature == "sigCreate"


async def test_malformed_signature_page_is_blind() -> None:
    def malformed(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTokenSupply":
            return _ok({"value": {"amount": "10", "decimals": 6}})
        if body["method"] == "getSignaturesForAddress":
            return _ok([{"not": "a signature"}])
        return _ok(None)

    window = await _load(malformed)
    assert isinstance(window, LaunchBlind)
    assert window.reason == "mint signature history malformed"


async def test_null_creation_transaction_and_zero_supply_are_blind() -> None:
    def supply(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTokenSupply":
            return _ok({"value": {"amount": "0", "decimals": 6}})
        return _ok([])

    zero = await _load(supply)
    assert isinstance(zero, LaunchBlind)
    assert zero.reason == "token supply is zero"

    def missing(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTokenSupply":
            return _ok({"value": {"amount": "10", "decimals": 6}})
        if body["method"] == "getSignaturesForAddress":
            return _ok([{"signature": "gone", "slot": 1, "err": None}])
        return _ok(None)

    gone = await _load(missing)
    assert isinstance(gone, LaunchBlind)
    assert gone.reason == "creation transaction unreadable"


async def _load(handler: object) -> object:
    rpc, client = _rpc(handler)
    try:
        return await load_launch_window(rpc, MINT, CURVE)
    finally:
        await client.aclose()


async def test_funder_hubs_and_prebuy_cap() -> None:
    limits = FunderLimits(
        hops=1, page_limit=1, prebuy_sigs=1, oldest_txs=5, wallet_max_sigs=20, busy_sigs=1
    )

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method == "getAccountInfo":
            if params[0].startswith("E"):
                return _ok({"value": {"executable": True, "owner": ft.SYS_PROGRAM}})
            if params[0].startswith("P"):
                return _ok({"value": {"executable": False, "owner": "Prog" * 11}})
            return _ok(None)
        if method == "getTransaction":
            return _ok(None)
        if method == "getSignaturesForAddress":
            return _ok([{"signature": "s1", "slot": 1, "err": None}])
        raise AssertionError(method)

    rpc, client = _rpc(handler)
    try:
        capped = await trace_funding(
            rpc, WALLET, reference_signature="buy", reference_slot=3, limits=limits
        )
        executable, why_e = await ft._hub(rpc, "E" * 44, frozenset(), limits)
        program, why_p = await ft._hub(rpc, "P" * 44, frozenset(), limits)
        missing, why_m = await ft._hub(rpc, "M" * 44, frozenset(), limits)
    finally:
        await client.aclose()
    assert capped.status == "blind"
    assert executable is True and "executable" in why_e
    assert program is True and "program-owned" in why_p
    assert missing is None and "unreadable" in why_m


async def test_score_report_turns_a_stale_launch_read_into_blind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _boom(*_args: object, **_kwargs: object) -> object:
        raise DataStale("launch window unreadable")

    monkeypatch.setattr("pumpgrok.tools.safety.score_report.load_launch_window", _boom)
    rpc, client = _rpc(lambda _request: _ok(None))
    try:
        blind = await _read_launch(ScoreReportIn(mint=MINT, curve_account=CURVE), rpc)
    finally:
        await client.aclose()
    assert isinstance(blind, LaunchBlind)


def test_reader_helpers_cover_the_rejected_shapes() -> None:
    assert lb._is_successful_create({"meta": {"err": "no"}}, MINT) is False
    assert CREATOR in lb._creator_ids(
        {
            "transaction": {
                "message": {
                    "accountKeys": [CREATOR],
                    "instructions": [
                        {
                            "programId": lb.PUMP_PROGRAM_ID,
                            "data": "52zoRTfx1nE",
                            "accounts": [MINT, "a", "b", "c", "d", OTHER],
                        }
                    ],
                }
            },
            "meta": {"err": None},
        },
        MINT,
        CREATOR,
    )
    assert lb._jito_tips({"transaction": {"message": {"accountKeys": []}}}) == frozenset()
    tip = next(iter(lb.JITO_TIP_ACCOUNTS))
    tipped = {
        "transaction": {"message": {"accountKeys": [tip]}},
        "meta": {"preBalances": [1], "postBalances": []},
    }
    assert lb._jito_tips(tipped) == frozenset()
    assert lb._lamports_increased([], [], 0) is False
    bad_close = {
        "transaction": {
            "message": {
                "accountKeys": [OTHER],
                "instructions": [{"parsed": {"type": "closeAccount", "info": {"destination": 1}}}],
            }
        },
        "meta": {},
    }
    assert lb._close_map(bad_close) == {}
    bad_amount = {
        "preTokenBalances": [{"mint": MINT, "owner": OTHER, "uiTokenAmount": {"amount": -1}}]
    }
    assert lb._token_amounts(bad_amount, "preTokenBalances", MINT) is None
    int_amount = {
        "preTokenBalances": [{"mint": MINT, "owner": OTHER, "uiTokenAmount": {"amount": 4}}]
    }
    assert lb._token_amounts(int_amount, "preTokenBalances", MINT) == {OTHER: 4}
    assert lb._curve_out({}, {CURVE: 4}, CURVE, 10) == 6
    buys, problem = lb._buys_from_tx(
        {"transaction": {"signatures": ["s"], "message": {"accountKeys": []}}, "meta": {}},
        mint=MINT,
        curve=CURVE,
        supply=10,
        slot=1,
        creation_slot=1,
        tx_index=0,
    )
    assert buys == [] and problem
    found, index, reason = lb._buys_in_block(
        {"transactions": ["not-a-tx"]},
        slot=1,
        mint=MINT,
        curve=CURVE,
        supply=10,
        creation_slot=1,
        creation_signature="s",
        creation_index=None,
    )
    assert found == [] and index is None and reason


def test_funder_helpers_cover_the_rejected_shapes() -> None:
    assert ft._parsed({"parsed": {"type": 1}}) is None
    assert ft._one_inbound({}, WALLET, "other", "transfer", {}) is None
    assert (
        ft._delta_in(
            {
                "meta": {"preBalances": [10, 0], "postBalances": [0, 10]},
                "transaction": {"message": {"accountKeys": [ft.SYS_PROGRAM, WALLET]}},
            },
            WALLET,
            1,
        )
        is None
    )
    assert ft._rows([{"no": "sig"}]) is None
    assert ft._prior([{"signature": "a", "slot": 1}], "missing", 3) == [
        {"signature": "a", "slot": 1}
    ]
    assert (
        ft._instructions(
            {"transaction": {"message": {"instructions": []}}, "meta": {"innerInstructions": ["x"]}}
        )
        == []
    )
    assert ft._sol_deltas({"transaction": {"message": {"accountKeys": ["a"]}}, "meta": {}}) == {}
    assert lb._signature({"transaction": {"signatures": [1]}}) is None
    assert lb._signature({}) is None
    assert lb._instructions({"transaction": {"message": {"instructions": []}}}) == []
    failed_tx = {
        "transaction": {"signatures": ["s"], "message": {"accountKeys": [MINT]}},
        "meta": {"err": "x"},
    }
    assert lb._buys_from_tx(
        failed_tx, mint=MINT, curve=CURVE, supply=10, slot=1, creation_slot=1, tx_index=0
    ) == ([], None)
    untouched = {
        "transaction": {"signatures": ["s"], "message": {"accountKeys": ["not-the-mint"]}},
        "meta": {"err": None, "preTokenBalances": [], "postTokenBalances": []},
    }
    assert lb._buys_from_tx(
        untouched, mint=MINT, curve=CURVE, supply=10, slot=1, creation_slot=1, tx_index=0
    ) == ([], None)


async def test_rpc_failures_are_blind() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTokenSupply":
            return _ok({"value": {"amount": "10", "decimals": 6}})
        return _ok_error()

    failed = await _load(down)
    assert isinstance(failed, LaunchBlind)

    def not_list(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTokenSupply":
            return _ok({"value": {"amount": "10", "decimals": 6}})
        return _ok({"not": "a list"})

    weird = await _load(not_list)
    assert isinstance(weird, LaunchBlind)
    assert "malformed" in weird.reason

    scenario = load_scenario("bundler_clear")

    def no_slot(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTransaction":
            tx = scenario["transactions"][0]
            return _ok({key: value for key, value in tx.items() if key != "slot"})
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    rpc, client = _rpc(no_slot)
    try:
        missing_slot = await load_launch_window(rpc, MINT, CURVE, creation_signature="sigCreate")
    finally:
        await client.aclose()
    assert isinstance(missing_slot, LaunchBlind)
    assert missing_slot.reason == "creation transaction has no slot"


async def test_more_rpc_failures_are_blind() -> None:
    def tx_down(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        if method == "getTokenSupply":
            return _ok({"value": {"amount": "10", "decimals": 6}})
        if method == "getSignaturesForAddress":
            return _ok([{"signature": "gone", "slot": 1, "err": None}])
        return _ok_error()

    unreadable = await _load(tx_down)
    assert isinstance(unreadable, LaunchBlind)
    assert unreadable.reason == "creation transaction unreadable"

    scenario = load_scenario("bundler_clear")

    def empty_block(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getBlock":
            return _ok(None)
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    rpc, client = _rpc(empty_block)
    try:
        no_block = await load_launch_window(rpc, MINT, CURVE, creation_signature="sigCreate")
    finally:
        await client.aclose()
    assert isinstance(no_block, LaunchBlind)
    assert no_block.reason == "creation slot has no block"

    rpc, client = _rpc(lambda _request: _ok_error())
    try:
        assert await ft._call(rpc, "getTransaction", ["x"]) is None
        assert await ft._transaction(rpc, "x") is None
    finally:
        await client.aclose()
