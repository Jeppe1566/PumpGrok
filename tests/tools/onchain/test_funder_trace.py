"""Multi-hop funder trace. It is not wired into the safety report. MockTransport only."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

import httpx

from pumpgrok.replay.clock import FixtureClock
from pumpgrok.tools.onchain.funder_trace import (
    SYS_PROGRAM,
    FunderLimits,
    trace_funding,
)
from pumpgrok.tools.onchain.rpc import RpcClient

START = 1469918176.385
WALLET = "W" * 44
FUNDER = "F" * 44
UPSTREAM = "G" * 44
BINANCE = "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9"
LIMITS = FunderLimits(
    hops=2,
    wallet_max_sigs=20,
    oldest_txs=10,
    prebuy_sigs=10,
    dust_lamports=1_000_000,
    busy_sigs=1000,
    page_limit=10,
)


def _transfer(signature: str, source: str, destination: str, slot: int) -> dict[str, object]:
    keys = [source, destination]
    return {
        "slot": slot,
        "transaction": {
            "signatures": [signature],
            "message": {
                "accountKeys": [{"pubkey": key} for key in keys],
                "instructions": [
                    {
                        "program": "system",
                        "parsed": {
                            "type": "transfer",
                            "info": {
                                "source": source,
                                "destination": destination,
                                "lamports": 2_000_000,
                            },
                        },
                    }
                ],
            },
        },
        "meta": {
            "err": None,
            "preBalances": [5_000_000, 0],
            "postBalances": [3_000_000, 2_000_000],
        },
    }


def _close(signature: str, wallet: str, owner: str, slot: int) -> dict[str, object]:
    return {
        "slot": slot,
        "transaction": {
            "signatures": [signature],
            "message": {
                "accountKeys": [{"pubkey": owner}, {"pubkey": wallet}],
                "instructions": [
                    {
                        "program": "spl-token",
                        "parsed": {
                            "type": "closeAccount",
                            "info": {"destination": wallet, "owner": owner, "account": "closed"},
                        },
                    }
                ],
            },
        },
        "meta": {"err": None, "preBalances": [2_000_000, 0], "postBalances": [0, 2_000_000]},
    }


def _rpc(handler: object) -> tuple[RpcClient, httpx.AsyncClient]:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START), random.Random(1))
    return rpc, client


def _result(result: object) -> httpx.Response:
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})


async def test_two_hops_record_edges_and_stop() -> None:
    txs = {
        "fundF": _transfer("fundF", FUNDER, WALLET, 5),
        "fundG": _transfer("fundG", UPSTREAM, FUNDER, 4),
    }
    histories = {
        WALLET: [
            {"signature": "buy", "slot": 10, "err": None},
            {"signature": "fundF", "slot": 5, "err": None},
        ],
        FUNDER: [
            {"signature": "fundF", "slot": 5, "err": None},
            {"signature": "fundG", "slot": 4, "err": None},
        ],
        UPSTREAM: [{"signature": "fundG", "slot": 4, "err": None}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method == "getTransaction":
            return _result(txs[params[0]])
        if method == "getAccountInfo":
            return _result({"value": {"executable": False, "owner": SYS_PROGRAM, "lamports": 1}})
        before = params[1].get("before") if len(params) > 1 else None
        rows = histories[params[0]]
        if before is None:
            return _result(rows)
        found = False
        older = []
        for row in rows:
            if found:
                older.append(row)
            found = found or row["signature"] == before
        return _result(older)

    rpc, client = _rpc(handler)
    try:
        traced = await trace_funding(
            rpc, WALLET, reference_signature="buy", reference_slot=10, limits=LIMITS
        )
    finally:
        await client.aclose()
    assert traced.status == "computed"
    assert [(edge.funder, edge.hop, edge.basis) for edge in traced.edges] == [
        (FUNDER, 1, "pre_buy"),
        (UPSTREAM, 2, "pre_buy"),
        (FUNDER, 1, "birth"),
        (UPSTREAM, 2, "birth"),
    ]


async def test_wallet_history_cap_is_blind() -> None:
    limits = FunderLimits(hops=1, wallet_max_sigs=2, page_limit=2, prebuy_sigs=2, oldest_txs=2)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method != "getSignaturesForAddress":
            raise AssertionError(method)
        if "before" in params[1]:
            return _result([])
        return _result(
            [
                {"signature": "a", "slot": 2, "err": None},
                {"signature": "b", "slot": 1, "err": None},
            ]
        )

    rpc, client = _rpc(handler)
    try:
        traced = await trace_funding(
            rpc, WALLET, reference_signature="buy", reference_slot=9, limits=limits
        )
    finally:
        await client.aclose()
    assert traced.status == "blind"
    assert "cap" in traced.reason


async def test_exchange_funder_is_a_hub_and_not_an_edge() -> None:
    txs = {"fund": _transfer("fund", BINANCE, WALLET, 5)}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method == "getTransaction":
            return _result(txs[params[0]])
        if method == "getSignaturesForAddress":
            before = params[1].get("before")
            if before == "buy":
                return _result([{"signature": "fund", "slot": 5, "err": None}])
            if before is None:
                return _result(
                    [
                        {"signature": "buy", "slot": 10, "err": None},
                        {"signature": "fund", "slot": 5, "err": None},
                    ]
                )
            return _result([])
        raise AssertionError(method)

    rpc, client = _rpc(handler)
    try:
        traced = await trace_funding(
            rpc, WALLET, reference_signature="buy", reference_slot=10, limits=LIMITS
        )
    finally:
        await client.aclose()
    assert traced.status == "computed"
    assert traced.edges == ()


async def test_token_close_is_recorded_as_funding() -> None:
    txs = {"close": _close("close", WALLET, FUNDER, 3)}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method, params = body["method"], body["params"]
        if method == "getTransaction":
            return _result(txs[params[0]])
        if method == "getAccountInfo":
            return _result({"value": {"executable": False, "owner": SYS_PROGRAM}})
        if method == "getSignaturesForAddress":
            before = params[1].get("before")
            if before == "buy":
                return _result([{"signature": "close", "slot": 3, "err": None}])
            if before is None and params[0] == WALLET:
                return _result(
                    [
                        {"signature": "buy", "slot": 8, "err": None},
                        {"signature": "close", "slot": 3, "err": None},
                    ]
                )
            return _result([])
        raise AssertionError(method)

    rpc, client = _rpc(handler)
    try:
        traced = await trace_funding(
            rpc,
            WALLET,
            reference_signature="buy",
            reference_slot=8,
            limits=FunderLimits(hops=1, page_limit=10),
        )
    finally:
        await client.aclose()
    assert traced.status == "computed"
    assert traced.edges[0].method == "token_account_close"
    assert traced.edges[0].funder == FUNDER
