"""RPC doubles for the bundler launch window. No network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

MINT = "So11111111111111111111111111111111111111112"
CURVE = "8" * 44
CREATOR = "9" * 44
BUYER_A = "A" * 44
BUYER_B = "B" * 44
JITO = "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5"
CREATE_DATA = "52zoRTfx1nE"
CREATE_SIG = "sigCreate"
CREATE_SLOT = 40

_NAMES = {
    "MINT": MINT,
    "CURVE": CURVE,
    "CREATOR": CREATOR,
    "BUYER_A": BUYER_A,
    "BUYER_B": BUYER_B,
    "JITO": JITO,
}
_FIXTURES = Path(__file__).parent / "fixtures"


def _name(value: str) -> str:
    return _NAMES.get(value, value)


def _tx(spec: dict[str, Any], slot: int) -> dict[str, Any]:
    keys = [_name(key) for key in spec["keys"]]
    balances = [1] * len(keys)
    post_balances = list(balances)
    if spec.get("jito"):
        post_balances[keys.index(JITO)] = balances[keys.index(JITO)] + 1000
    instructions: list[dict[str, Any]] = []
    if spec.get("create"):
        instructions.append(
            {
                "programId": "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P",
                "accounts": [MINT, "auth" * 11, CURVE, "ata" * 11, "global" * 8, CREATOR],
                "data": CREATE_DATA,
            }
        )
    close = spec.get("close")
    if isinstance(close, dict):
        instructions.append(
            {
                "program": "spl-token",
                "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                "parsed": {
                    "type": "closeAccount",
                    "info": {
                        "destination": _name(str(close["destination"])),
                        "owner": _name(str(close["owner"])),
                    },
                },
            }
        )
    return {
        "slot": slot,
        "transaction": {
            "signatures": [spec["signature"]],
            "message": {
                "accountKeys": [{"pubkey": key} for key in keys],
                "instructions": instructions,
            },
        },
        "meta": {
            "err": None,
            "fee": 5000,
            "preBalances": balances,
            "postBalances": post_balances,
            "preTokenBalances": _token_rows(spec.get("pre") or {}),
            "postTokenBalances": _token_rows(spec.get("post") or {}),
            "innerInstructions": [],
        },
    }


def _token_rows(amounts: dict[str, str]) -> list[dict[str, Any]]:
    return [
        {
            "mint": MINT,
            "owner": _name(owner),
            "uiTokenAmount": {"amount": amount, "decimals": 6},
        }
        for owner, amount in amounts.items()
    ]


def load_scenario(name: str) -> dict[str, Any]:
    """One committed launch scenario: clear, conditional, or kill."""
    payload = json.loads((_FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    slot = int(payload["slot"])
    txs = [_tx(spec, slot) for spec in payload["transactions"]]
    return {"supply": str(payload["supply"]), "slot": slot, "transactions": txs}


def scenario_response(
    scenario: dict[str, Any], method: str, params: list[Any]
) -> httpx.Response | None:
    """Answer the launch reader's methods for ``scenario``. None when this call is unrelated."""
    slot = int(scenario["slot"])
    txs: list[dict[str, Any]] = scenario["transactions"]
    by_sig = {tx["transaction"]["signatures"][0]: tx for tx in txs}
    if method == "getTokenSupply":
        result: Any = {
            "context": {"slot": slot},
            "value": {"amount": scenario["supply"], "decimals": 6},
        }
    elif method == "getSignaturesForAddress" and params and params[0] == MINT:
        result = [
            {"signature": tx["transaction"]["signatures"][0], "slot": slot, "err": None}
            for tx in reversed(txs)
        ]
    elif method == "getTransaction" and params and params[0] in by_sig:
        result = by_sig[params[0]]
    elif method == "getBlock":
        if params and params[0] == slot:
            result = {"blockTime": 1_700_000_000, "transactions": txs}
        else:
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32007, "message": "Slot skipped"},
                },
            )
    else:
        return None
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})


def clean_launch_response(method: str, params: list[Any]) -> httpx.Response | None:
    """The committed clear scenario, for score-report tests that are not about bundlers."""
    return scenario_response(load_scenario("bundler_clear"), method, params)
