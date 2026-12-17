"""Multi-hop SOL funder trace. Not called by the safety report.

The report's 45-second budget cannot hold a wallet-history walk. This
function is the port of that walk so a later job can call it on its own.
Every capped or failed lookup is blind. Known exchange and program accounts
are hubs: they stop a hop and do not become a cluster edge.

Read-only RPC through the injected client. No URL or key is logged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pumpgrok.core.errors import DataStale
from pumpgrok.tools.onchain.launch_block import PUMP_PROGRAM_ID, account_keys
from pumpgrok.tools.onchain.rpc import RpcClient, RpcError

SYS_PROGRAM = "11111111111111111111111111111111"
TOKEN_PROGRAMS = frozenset(
    {
        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    }
)
KNOWN_EXCHANGES = {
    "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9": "Binance",
    "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM": "Binance 2",
    "H8sMJSCQxfKiFTCfDR3DUMLPwcRbM61LGFJ8N4dK3WjS": "Coinbase",
    "2AQdpHJ2JpcEgPiATUXjQxA8QmafFegfQwSLWSprPicm": "Coinbase 2",
}
PROTOCOL_ACCOUNTS = frozenset(
    {
        "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8",
        "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C",
        "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK",
        "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo",
        "Eo7WjKq67rjJQSZxS6z3YkapzY3eMj6Xy8X5EQVn5UaB",
        "PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY",
        PUMP_PROGRAM_ID,
        "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA",
        "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
        SYS_PROGRAM,
        *TOKEN_PROGRAMS,
    }
)

_TX_CONFIG = {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}


@dataclass(frozen=True, slots=True)
class FunderLimits:
    """Caps. Defaults match the desk audit; tests pass a smaller set."""

    hops: int = 2
    wallet_max_sigs: int = 20_000
    oldest_txs: int = 25
    prebuy_sigs: int = 150
    dust_lamports: int = 1_000_000
    busy_sigs: int = 1000
    page_limit: int = 1000


@dataclass(frozen=True, slots=True)
class FundingHop:
    wallet: str
    status: Literal["ok", "blind"]
    reason: str
    funder: str | None = None
    method: str | None = None
    signature: str | None = None
    slot: int | None = None
    lamports: int | None = None


@dataclass(frozen=True, slots=True)
class FundingEdge:
    wallet: str
    funder: str
    hop: int
    basis: Literal["pre_buy", "birth"]
    method: str
    signature: str
    lamports: int


@dataclass(frozen=True, slots=True)
class FunderTrace:
    status: Literal["computed", "blind"]
    reason: str
    prebuy: tuple[FundingHop, ...]
    birth: tuple[FundingHop, ...]
    edges: tuple[FundingEdge, ...]


@dataclass(frozen=True, slots=True)
class _Inbound:
    funder: str
    method: str
    lamports: int


def _sol_deltas(tx: dict[str, Any]) -> dict[str, int]:
    keys = account_keys(tx)
    meta = tx.get("meta") if isinstance(tx.get("meta"), dict) else {}
    pre = meta.get("preBalances") if isinstance(meta, dict) else None
    post = meta.get("postBalances") if isinstance(meta, dict) else None
    if not isinstance(pre, list) or not isinstance(post, list):
        return {}
    deltas: dict[str, int] = {}
    for index, key in enumerate(keys):
        if (
            index < len(pre)
            and index < len(post)
            and isinstance(pre[index], int)
            and isinstance(post[index], int)
        ):
            deltas[key] = post[index] - pre[index]
    return deltas


def _instructions(tx: dict[str, Any]) -> list[dict[str, Any]]:
    message = tx.get("transaction", {})
    message = message.get("message", {}) if isinstance(message, dict) else {}
    found = [ix for ix in _list(message.get("instructions")) if isinstance(ix, dict)]
    meta = tx.get("meta") if isinstance(tx.get("meta"), dict) else {}
    groups = meta.get("innerInstructions") if isinstance(meta, dict) else None
    for group in _list(groups):
        if isinstance(group, dict):
            found.extend(ix for ix in _list(group.get("instructions")) if isinstance(ix, dict))
    return found


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _parsed(ix: dict[str, Any]) -> tuple[str, str, dict[str, Any]] | None:
    parsed = ix.get("parsed")
    if not isinstance(parsed, dict):
        return None
    info = parsed.get("info")
    program = ix.get("program")
    kind = parsed.get("type")
    if isinstance(program, str) and isinstance(kind, str) and isinstance(info, dict):
        return program, kind, info
    return None


def _transfer_in(info: dict[str, Any], wallet: str, kind: str) -> _Inbound | None:
    destination = (
        info.get("destination")
        if kind in {"transfer", "transferWithSeed"}
        else info.get("newAccount")
    )
    source = info.get("source")
    lamports = info.get("lamports")
    if destination != wallet or not isinstance(source, str) or source == wallet:
        return None
    if isinstance(lamports, bool) or not isinstance(lamports, int):
        return None
    method = "transfer" if kind.startswith("transfer") else "create_account"
    return _Inbound(source, method, lamports)


def _close_in(tx: dict[str, Any], info: dict[str, Any], wallet: str) -> _Inbound | None:
    if info.get("destination") != wallet:
        return None
    keys = account_keys(tx)
    fee_payer = keys[0] if keys else None
    owner = info.get("owner") if isinstance(info.get("owner"), str) else info.get("multisigOwner")
    if owner == wallet and fee_payer == wallet:
        return None
    funder = fee_payer if isinstance(fee_payer, str) and fee_payer != wallet else None
    if funder is None and isinstance(owner, str) and owner != wallet:
        funder = owner
    if funder is None:
        return None
    lamports = max(_sol_deltas(tx).get(wallet, 0), 0)
    return _Inbound(funder, "token_account_close", lamports)


def _delta_in(tx: dict[str, Any], wallet: str, dust: int) -> _Inbound | None:
    deltas = _sol_deltas(tx)
    gain = deltas.get(wallet, 0)
    if gain < dust:
        return None
    best: str | None = None
    lost = 0
    for key, delta in deltas.items():
        if key == wallet or key in PROTOCOL_ACCOUNTS:
            continue
        if -delta > lost:
            lost = -delta
            best = key
    if best is None:
        return None
    return _Inbound(best, "balance_delta", gain)


def _inbounds(tx: dict[str, Any], wallet: str, dust: int) -> list[_Inbound]:
    meta = tx.get("meta")
    if not isinstance(meta, dict) or meta.get("err") is not None:
        return []
    found: list[_Inbound] = []
    for ix in _instructions(tx):
        parsed = _parsed(ix)
        if parsed is None:
            continue
        program, kind, info = parsed
        inbound = _one_inbound(tx, wallet, program, kind, info)
        if inbound is not None:
            found.append(inbound)
    if not found:
        delta = _delta_in(tx, wallet, dust)
        if delta is not None:
            found.append(delta)
    return [
        item for item in found if item.lamports >= dust or item.method.startswith("token_account")
    ]


def _one_inbound(
    tx: dict[str, Any], wallet: str, program: str, kind: str, info: dict[str, Any]
) -> _Inbound | None:
    if program == "system" and kind in {
        "transfer",
        "transferWithSeed",
        "createAccount",
        "createAccountWithSeed",
    }:
        return _transfer_in(info, wallet, kind)
    if program in {"spl-token", "spl-token-2022"} and kind == "closeAccount":
        return _close_in(tx, info, wallet)
    return None


def _largest(events: list[_Inbound]) -> _Inbound:
    return max(events, key=lambda item: item.lamports)


async def _call(rpc: RpcClient, method: str, params: list[Any]) -> Any | None:
    try:
        return await rpc.call(method, params)
    except (RpcError, DataStale):
        return None


async def _transaction(rpc: RpcClient, signature: str) -> dict[str, Any] | None:
    result = await _call(rpc, "getTransaction", [signature, _TX_CONFIG])
    return result if isinstance(result, dict) else None


def _rows(page: object) -> list[dict[str, Any]] | None:
    if not isinstance(page, list):
        return None
    rows: list[dict[str, Any]] = []
    for entry in page:
        if not isinstance(entry, dict) or not isinstance(entry.get("signature"), str):
            return None
        rows.append(entry)
    return rows


async def _page_until(
    rpc: RpcClient, wallet: str, limits: FunderLimits, *, before: str | None
) -> tuple[list[dict[str, Any]], bool, str]:
    """Newest-first signatures. The bool is True when the oldest signature was reached."""
    collected: list[dict[str, Any]] = []
    cursor = before
    while len(collected) < limits.wallet_max_sigs:
        params: dict[str, Any] = {"limit": limits.page_limit}
        if cursor is not None:
            params["before"] = cursor
        page = await _call(rpc, "getSignaturesForAddress", [wallet, params])
        if page is None:
            return collected, False, "wallet signature history unreadable"
        rows = _rows(page)
        if rows is None:
            return collected, False, "wallet signature history malformed"
        if not rows:
            return collected, True, "end"
        collected.extend(rows)
        cursor = rows[-1]["signature"]
        if len(rows) < limits.page_limit:
            return collected, True, "end"
    return collected, False, f"wallet history cap {limits.wallet_max_sigs} hit before oldest"


def _hop_from(wallet: str, inbound: _Inbound, entry: dict[str, Any]) -> FundingHop:
    slot = entry.get("slot") if isinstance(entry.get("slot"), int) else None
    return FundingHop(
        wallet=wallet,
        status="ok",
        reason="inbound sol found",
        funder=inbound.funder,
        method=inbound.method,
        signature=entry["signature"],
        slot=slot,
        lamports=inbound.lamports,
    )


async def _prebuy_hop(
    rpc: RpcClient, wallet: str, signature: str, limits: FunderLimits
) -> FundingHop:
    examined = 0
    cursor = signature
    while True:
        page = await _call(
            rpc, "getSignaturesForAddress", [wallet, {"limit": limits.page_limit, "before": cursor}]
        )
        if page is None:
            return FundingHop(wallet, "blind", "wallet signature history unreadable")
        rows = _rows(page)
        if rows is None:
            return FundingHop(wallet, "blind", "wallet signature history malformed")
        if not rows:
            return FundingHop(wallet, "ok", "no inbound sol before the reference")
        found = await _scan_prebuy_page(rpc, wallet, rows, examined, limits)
        if isinstance(found, FundingHop):
            return found
        examined = found
        cursor = rows[-1]["signature"]
        if len(rows) < limits.page_limit:
            return FundingHop(wallet, "ok", "no inbound sol before the reference")


async def _scan_prebuy_page(
    rpc: RpcClient,
    wallet: str,
    rows: list[dict[str, Any]],
    examined: int,
    limits: FunderLimits,
) -> FundingHop | int:
    seen = examined
    for entry in rows:
        if entry.get("err") is not None:
            continue
        if seen >= limits.prebuy_sigs:
            return FundingHop(wallet, "blind", "no inbound sol inside the pre-buy cap")
        tx = await _transaction(rpc, entry["signature"])
        if tx is None:
            return FundingHop(wallet, "blind", "wallet transaction unreadable")
        seen += 1
        events = _inbounds(tx, wallet, limits.dust_lamports)
        if events:
            return _hop_from(wallet, _largest(events), entry)
    return seen


async def _birth_hop(
    rpc: RpcClient, wallet: str, reference_signature: str, reference_slot: int, limits: FunderLimits
) -> FundingHop:
    sigs, reached, why = await _page_until(rpc, wallet, limits, before=None)
    if not reached:
        return FundingHop(wallet, "blind", why)
    prior = _prior(list(reversed(sigs)), reference_signature, reference_slot)
    examined = 0
    for entry in prior:
        if entry.get("err") is not None:
            continue
        if examined >= limits.oldest_txs:
            return FundingHop(wallet, "blind", "no inbound sol inside the oldest-transaction cap")
        tx = await _transaction(rpc, entry["signature"])
        if tx is None:
            return FundingHop(wallet, "blind", "wallet transaction unreadable")
        examined += 1
        events = _inbounds(tx, wallet, limits.dust_lamports)
        if events:
            return _hop_from(wallet, _largest(events), entry)
    if len(prior) > limits.oldest_txs:
        return FundingHop(wallet, "blind", "no inbound sol inside the oldest-transaction cap")
    return FundingHop(wallet, "ok", "no inbound sol before the reference")


def _prior(oldest_first: list[dict[str, Any]], signature: str, slot: int) -> list[dict[str, Any]]:
    for index, entry in enumerate(oldest_first):
        if entry["signature"] == signature:
            return oldest_first[:index]
    return [
        entry
        for entry in oldest_first
        if isinstance(entry.get("slot"), int) and entry["slot"] < slot
    ]


def _account_hub(account: object) -> tuple[bool | None, str] | None:
    """A hub verdict from the account, ``None`` when activity still has to be counted."""
    if account is None:
        return None, "funder account unreadable"
    value = account.get("value") if isinstance(account, dict) else None
    if isinstance(value, dict) and value.get("executable") is True:
        return True, "executable program"
    owner = value.get("owner") if isinstance(value, dict) else None
    if isinstance(owner, str) and owner not in {SYS_PROGRAM, *TOKEN_PROGRAMS}:
        return True, "program-owned account"
    return None


def _named_hub(funder: str, linked: frozenset[str]) -> tuple[bool, str] | None:
    if funder in linked:
        return False, "linked wallet"
    if funder in KNOWN_EXCHANGES:
        return True, "known exchange hot wallet"
    if funder in PROTOCOL_ACCOUNTS:
        return True, "protocol account"
    return None


async def _hub(
    rpc: RpcClient, funder: str, linked: frozenset[str], limits: FunderLimits
) -> tuple[bool | None, str]:
    named = _named_hub(funder, linked)
    if named is not None:
        return named
    account = await _call(rpc, "getAccountInfo", [funder, {"encoding": "base64"}])
    classified = _account_hub(account)
    if classified is not None:
        return classified
    page = await _call(rpc, "getSignaturesForAddress", [funder, {"limit": limits.page_limit}])
    rows = _rows(page) if page is not None else None
    if rows is None:
        return None, "funder activity unreadable"
    if len(rows) >= limits.busy_sigs:
        return True, "busy account"
    return False, "ordinary account"


async def _chain(
    rpc: RpcClient,
    *,
    wallet: str,
    signature: str,
    slot: int,
    linked: frozenset[str],
    limits: FunderLimits,
    basis: Literal["pre_buy", "birth"],
) -> tuple[list[FundingHop], list[FundingEdge], str | None]:
    hops: list[FundingHop] = []
    edges: list[FundingEdge] = []
    current, current_sig, current_slot = wallet, signature, slot
    for hop in range(1, limits.hops + 1):
        traced = await _one_hop(rpc, current, current_sig, current_slot, limits=limits, basis=basis)
        hops.append(traced)
        if traced.status == "blind":
            return hops, edges, traced.reason
        if (
            traced.funder is None
            or traced.signature is None
            or traced.slot is None
            or traced.method is None
        ):
            return hops, edges, None
        is_hub, why = await _hub(rpc, traced.funder, linked | {current}, limits)
        if is_hub is None:
            return hops, edges, why
        if is_hub:
            return hops, edges, None
        lamports = traced.lamports if traced.lamports is not None else 0
        edges.append(
            FundingEdge(
                wallet, traced.funder, hop, basis, traced.method, traced.signature, lamports
            )
        )
        current, current_sig, current_slot = traced.funder, traced.signature, traced.slot
    return hops, edges, None


async def _one_hop(
    rpc: RpcClient,
    wallet: str,
    signature: str,
    slot: int,
    *,
    limits: FunderLimits,
    basis: Literal["pre_buy", "birth"],
) -> FundingHop:
    if basis == "pre_buy":
        return await _prebuy_hop(rpc, wallet, signature, limits)
    return await _birth_hop(rpc, wallet, signature, slot, limits)


async def trace_funding(
    rpc: RpcClient,
    wallet: str,
    *,
    reference_signature: str,
    reference_slot: int,
    linked: frozenset[str] = frozenset(),
    limits: FunderLimits | None = None,
) -> FunderTrace:
    """Trace who funded ``wallet`` before ``reference_signature``, up to ``limits.hops``.

    Runs the backward pre-buy walk and the oldest-first birth walk. Neither
    result is consulted by ``safety.score_report``.
    """
    active = limits if limits is not None else FunderLimits()
    prebuy, pre_edges, pre_blind = await _chain(
        rpc,
        wallet=wallet,
        signature=reference_signature,
        slot=reference_slot,
        linked=linked,
        limits=active,
        basis="pre_buy",
    )
    birth, birth_edges, birth_blind = await _chain(
        rpc,
        wallet=wallet,
        signature=reference_signature,
        slot=reference_slot,
        linked=linked,
        limits=active,
        basis="birth",
    )
    reason = pre_blind or birth_blind or "computed"
    status: Literal["computed", "blind"] = "blind" if pre_blind or birth_blind else "computed"
    return FunderTrace(status, reason, tuple(prebuy), tuple(birth), (*pre_edges, *birth_edges))
