"""Launch-window read for the bundler check (read-only RPC).

Finds the mint's pump.fun create by paging ``getSignaturesForAddress`` up to
``MINT_SIGNATURE_CAP``. A full page that hits the cap has not reached the
creation transaction, so the read is blind. The creation slot and the next
``LAUNCH_AHEAD_SLOTS`` slots are read with ``getBlock``. Skipped leader slots
after the creation slot are empty, not failures. Anything else that hides a
buy is blind.

The multi-hop funder walk lives in ``funder_trace`` and is not called here.
This module performs no HTTP outside the injected client and logs no URL.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from pumpgrok.core.errors import DataStale
from pumpgrok.tools.onchain.rpc import RpcClient, RpcError

PUMP_PROGRAM_ID = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"
MINT_SIGNATURE_CAP = 1000
SIGNATURE_PAGE_LIMIT = 1000
CREATION_SCAN = 16
LAUNCH_AHEAD_SLOTS = 3

# Leader-skipped or not-yet-available slots. A creation slot with one of these
# is blind; a later slot is an empty slot.
_SKIPPED_BLOCK_CODES = frozenset({-32004, -32007, -32009})

_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {char: index for index, char in enumerate(_BASE58)}

_PUMP_IX_NAMES = (
    "create",
    "create_v2",
    "buy",
    "buy_v2",
    "buy_exact_sol_in",
    "buy_exact_quote_in",
    "sell",
    "sell_v2",
)
_CREATE_NAMES = frozenset({"create", "create_v2"})
_PUMP_DISCRIMINATORS = {
    hashlib.sha256(f"global:{name}".encode()).digest()[:8]: name for name in _PUMP_IX_NAMES
}

# Public Jito tip accounts. A SOL credit to one of these inside a buy is a tip.
JITO_TIP_ACCOUNTS = frozenset(
    {
        "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5",
        "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
        "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY",
        "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
        "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLhNdXx1",
        "ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt",
        "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL",
        "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT",
    }
)

_BLOCK_CONFIG = {
    "encoding": "jsonParsed",
    "transactionDetails": "full",
    "maxSupportedTransactionVersion": 0,
    "rewards": False,
}
_TX_CONFIG = {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}


@dataclass(frozen=True, slots=True)
class LaunchBuy:
    """One wallet credited with tokens while the curve paid them out."""

    slot: int
    slot_delta: int
    tx_index: int
    signature: str
    buyer: str
    fee_payer: str
    token_amount: int
    jito_tip_accounts: frozenset[str]
    close_counterparties: frozenset[str]


@dataclass(frozen=True, slots=True)
class LaunchWindow:
    """A verified creation plus the buys in the slot window."""

    mint: str
    curve_account: str
    supply: int
    creation_signature: str
    creation_slot: int
    creator_ids: frozenset[str]
    buys: tuple[LaunchBuy, ...]


@dataclass(frozen=True, slots=True)
class LaunchBlind:
    """The window could not be proved. Callers fail closed."""

    reason: str


def _b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        digit = _BASE58_INDEX.get(char)
        if digit is None:
            raise ValueError("character outside the base58 alphabet")
        number = number * 58 + digit
    leading = len(text) - len(text.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading + body


def account_keys(tx: dict[str, Any]) -> list[str]:
    """Static keys plus address-lookup loads, in balance-array order."""
    message = _message(tx)
    keys: list[str] = []
    for key in _as_list(message.get("accountKeys")):
        text = _key_text(key)
        if text is not None:
            keys.append(text)
    meta = tx.get("meta")
    loaded = meta.get("loadedAddresses") if isinstance(meta, dict) else None
    if not isinstance(loaded, dict):
        return keys
    for bucket in ("writable", "readonly"):
        for key in _as_list(loaded.get(bucket)):
            if isinstance(key, str):
                keys.append(key)
    return keys


def _message(tx: dict[str, Any]) -> dict[str, Any]:
    transaction = tx.get("transaction")
    if isinstance(transaction, dict):
        message = transaction.get("message")
        if isinstance(message, dict):
            return message
    return {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _key_text(key: object) -> str | None:
    if isinstance(key, str):
        return key
    if isinstance(key, dict):
        pubkey = key.get("pubkey")
        if isinstance(pubkey, str):
            return pubkey
    return None


def _signature(tx: dict[str, Any]) -> str | None:
    transaction = tx.get("transaction")
    if not isinstance(transaction, dict):
        return None
    signatures = transaction.get("signatures")
    if isinstance(signatures, list) and signatures and isinstance(signatures[0], str):
        return signatures[0]
    return None


def _instructions(tx: dict[str, Any]) -> list[dict[str, Any]]:
    found = [ix for ix in _as_list(_message(tx).get("instructions")) if isinstance(ix, dict)]
    meta = tx.get("meta")
    if not isinstance(meta, dict):
        return found
    for group in _as_list(meta.get("innerInstructions")):
        if isinstance(group, dict):
            found.extend(ix for ix in _as_list(group.get("instructions")) if isinstance(ix, dict))
    return found


def _ix_accounts(ix: dict[str, Any], keys: list[str]) -> list[str]:
    accounts: list[str] = []
    for item in _as_list(ix.get("accounts")):
        if isinstance(item, str):
            accounts.append(item)
        elif isinstance(item, int) and 0 <= item < len(keys):
            accounts.append(keys[item])
    return accounts


def _pump_name(ix: dict[str, Any]) -> str | None:
    if ix.get("programId") != PUMP_PROGRAM_ID:
        return None
    data = ix.get("data")
    if not isinstance(data, str) or not data:
        return None
    try:
        raw = _b58decode(data)
    except ValueError:
        return None
    return _PUMP_DISCRIMINATORS.get(raw[:8])


def pump_instructions(tx: dict[str, Any]) -> list[tuple[str, list[str]]]:
    """``(name, accounts)`` for each recognized pump instruction in ``tx``."""
    keys = account_keys(tx)
    named: list[tuple[str, list[str]]] = []
    for ix in _instructions(tx):
        name = _pump_name(ix)
        if name is not None:
            named.append((name, _ix_accounts(ix, keys)))
    return named


def _is_successful_create(tx: dict[str, Any], mint: str) -> bool:
    meta = tx.get("meta")
    if not isinstance(meta, dict) or meta.get("err") is not None:
        return False
    return any(
        name in _CREATE_NAMES and mint in accounts for name, accounts in pump_instructions(tx)
    )


def _creator_ids(tx: dict[str, Any], mint: str, supplied: str | None) -> frozenset[str]:
    ids: set[str] = set()
    if supplied:
        ids.add(supplied)
    keys = account_keys(tx)
    if keys:
        ids.add(keys[0])
    for name, accounts in pump_instructions(tx):
        if name in _CREATE_NAMES and mint in accounts and len(accounts) > 5:
            ids.add(accounts[5])
    return frozenset(ids)


def _jito_tips(tx: dict[str, Any]) -> frozenset[str]:
    keys = account_keys(tx)
    meta = tx.get("meta")
    if not isinstance(meta, dict):
        return frozenset()
    pre = meta.get("preBalances")
    post = meta.get("postBalances")
    if not isinstance(pre, list) or not isinstance(post, list):
        return frozenset()
    tipped = {
        key
        for index, key in enumerate(keys)
        if key in JITO_TIP_ACCOUNTS and _lamports_increased(pre, post, index)
    }
    return frozenset(tipped)


def _lamports_increased(pre: list[Any], post: list[Any], index: int) -> bool:
    if index >= len(pre) or index >= len(post):
        return False
    before, after = pre[index], post[index]
    return isinstance(before, int) and isinstance(after, int) and after > before


def _close_map(tx: dict[str, Any]) -> dict[str, frozenset[str]]:
    """Destination to the other wallets that closed an account into it."""
    keys = account_keys(tx)
    fee_payer = keys[0] if keys else None
    found: dict[str, set[str]] = {}
    for ix in _instructions(tx):
        parsed = ix.get("parsed")
        if not isinstance(parsed, dict) or parsed.get("type") != "closeAccount":
            continue
        info = parsed.get("info")
        if not isinstance(info, dict):
            continue
        destination = info.get("destination")
        if not isinstance(destination, str):
            continue
        owner = (
            info.get("owner") if isinstance(info.get("owner"), str) else info.get("multisigOwner")
        )
        owner_text = owner if isinstance(owner, str) else None
        if owner_text == destination and fee_payer == destination:
            continue
        parties = found.setdefault(destination, set())
        if isinstance(fee_payer, str) and fee_payer != destination:
            parties.add(fee_payer)
        if owner_text is not None and owner_text != destination:
            parties.add(owner_text)
    return {dest: frozenset(parties) for dest, parties in found.items() if parties}


def _token_amounts(meta: dict[str, Any], side: str, mint: str) -> dict[str, int] | None:
    """Owner to raw amount. ``None`` when a row for ``mint`` cannot be read."""
    amounts: dict[str, int] = {}
    for entry in _as_list(meta.get(side)):
        parsed = _token_row(entry, mint)
        if parsed is None:
            continue
        if not isinstance(parsed, tuple):
            return None
        owner, amount = parsed
        amounts[owner] = amount
    return amounts


def _token_row(entry: object, mint: str) -> tuple[str, int] | str | None:
    if not isinstance(entry, dict) or entry.get("mint") != mint:
        return None
    owner = entry.get("owner")
    ui = entry.get("uiTokenAmount")
    if not isinstance(owner, str) or not isinstance(ui, dict):
        return "malformed"
    amount = ui.get("amount")
    if isinstance(amount, str) and amount.isdigit():
        return owner, int(amount)
    if isinstance(amount, int) and not isinstance(amount, bool) and amount >= 0:
        return owner, amount
    return "malformed"


def _curve_out(pre: dict[str, int], post: dict[str, int], curve: str, supply: int) -> int:
    # On the create, the curve starts empty and ends holding the unsold remainder.
    if curve not in pre and curve in post:
        return supply - post[curve]
    return pre.get(curve, 0) - post.get(curve, 0)


def _gainers(pre: dict[str, int], post: dict[str, int], curve: str) -> dict[str, int]:
    owners = set(pre) | set(post)
    return {
        owner: post.get(owner, 0) - pre.get(owner, 0)
        for owner in owners
        if owner != curve and post.get(owner, 0) - pre.get(owner, 0) > 0
    }


def _buys_from_tx(
    tx: dict[str, Any],
    *,
    mint: str,
    curve: str,
    supply: int,
    slot: int,
    creation_slot: int,
    tx_index: int,
) -> tuple[list[LaunchBuy], str | None]:
    meta = tx.get("meta")
    signature = _signature(tx)
    keys = account_keys(tx)
    if not isinstance(meta, dict) or signature is None or not keys:
        return [], "launch transaction is missing meta, signature, or account keys"
    if meta.get("err") is not None:
        return [], None
    pre = _token_amounts(meta, "preTokenBalances", mint)
    post = _token_amounts(meta, "postTokenBalances", mint)
    if pre is None or post is None:
        return [], "launch transaction token balances are malformed"
    if not pre and not post and mint not in keys:
        return [], None
    curve_out = _curve_out(pre, post, curve, supply)
    gainers = _gainers(pre, post, curve)
    if curve_out <= 0 or not gainers:
        return [], None
    tips = _jito_tips(tx)
    closes = _close_map(tx)
    buys = [
        LaunchBuy(
            slot=slot,
            slot_delta=slot - creation_slot,
            tx_index=tx_index,
            signature=signature,
            buyer=buyer,
            fee_payer=keys[0],
            token_amount=amount,
            jito_tip_accounts=tips,
            close_counterparties=closes.get(buyer, frozenset()),
        )
        for buyer, amount in gainers.items()
    ]
    return buys, None


async def _supply(rpc: RpcClient, mint: str) -> int | LaunchBlind:
    try:
        result = await rpc.call("getTokenSupply", [mint])
        amount = int(result["value"]["amount"])
    except (RpcError, DataStale, KeyError, TypeError, ValueError):
        return LaunchBlind("token supply unreadable")
    if amount <= 0:
        return LaunchBlind("token supply is zero")
    return amount


async def _rpc_list(rpc: RpcClient, method: str, params: list[Any]) -> list[Any] | LaunchBlind:
    try:
        result = await rpc.call(method, params)
    except (RpcError, DataStale):
        return LaunchBlind(f"{method} unreadable")
    if not isinstance(result, list):
        return LaunchBlind(f"{method} malformed")
    return result


def _signature_rows(page: list[Any]) -> list[dict[str, Any]] | None:
    rows: list[dict[str, Any]] = []
    for entry in page:
        if not isinstance(entry, dict) or not isinstance(entry.get("signature"), str):
            return None
        rows.append(entry)
    return rows


async def _page_signatures(
    rpc: RpcClient, mint: str, cap: int
) -> list[dict[str, Any]] | LaunchBlind:
    collected: list[dict[str, Any]] = []
    before: str | None = None
    while len(collected) < cap:
        limit = min(SIGNATURE_PAGE_LIMIT, cap - len(collected))
        params: dict[str, Any] = {"limit": limit}
        if before is not None:
            params["before"] = before
        page = await _rpc_list(rpc, "getSignaturesForAddress", [mint, params])
        if isinstance(page, LaunchBlind):
            return page
        if not page:
            return collected
        rows = _signature_rows(page)
        if rows is None:
            return LaunchBlind("mint signature history malformed")
        collected.extend(rows)
        if len(page) < limit:
            return collected
        before = rows[-1]["signature"]
    return LaunchBlind(f"mint signature cap {cap} hit before the creation transaction")


async def _transaction(rpc: RpcClient, signature: str) -> dict[str, Any] | LaunchBlind:
    try:
        result = await rpc.call("getTransaction", [signature, _TX_CONFIG])
    except (RpcError, DataStale):
        return LaunchBlind("creation transaction unreadable")
    if not isinstance(result, dict):
        return LaunchBlind("creation transaction unreadable")
    return result


async def _creation_from_history(
    rpc: RpcClient, mint: str, cap: int
) -> tuple[str, int, dict[str, Any]] | LaunchBlind:
    paged = await _page_signatures(rpc, mint, cap)
    if isinstance(paged, LaunchBlind):
        return paged
    if not paged:
        return LaunchBlind("mint has no signatures")
    examined = 0
    for entry in reversed(paged):
        if entry.get("err") is not None:
            continue
        if examined >= CREATION_SCAN:
            return LaunchBlind("creation transaction not found within the oldest scan window")
        examined += 1
        tx = await _transaction(rpc, entry["signature"])
        if isinstance(tx, LaunchBlind):
            return tx
        if _is_successful_create(tx, mint):
            return _creation_slot(entry["signature"], tx)
    return LaunchBlind("no pump.fun create for this mint in its signature history")


def _creation_slot(
    signature: str, tx: dict[str, Any]
) -> tuple[str, int, dict[str, Any]] | LaunchBlind:
    slot = tx.get("slot")
    if isinstance(slot, int) and not isinstance(slot, bool):
        return signature, slot, tx
    return LaunchBlind("creation transaction has no slot")


async def _creation_from_signature(
    rpc: RpcClient, mint: str, signature: str
) -> tuple[str, int, dict[str, Any]] | LaunchBlind:
    tx = await _transaction(rpc, signature)
    if isinstance(tx, LaunchBlind):
        return tx
    if not _is_successful_create(tx, mint):
        return LaunchBlind("signature is not a successful pump.fun create for this mint")
    slot = tx.get("slot")
    if not isinstance(slot, int) or isinstance(slot, bool):
        return LaunchBlind("creation transaction has no slot")
    return signature, slot, tx


async def _block(rpc: RpcClient, slot: int) -> tuple[dict[str, Any] | None, LaunchBlind | None]:
    """Return ``(block, None)``, ``(None, None)`` for a skipped slot, or ``(None, blind)``."""
    try:
        outcome = await rpc.call_outcome("getBlock", [slot, _BLOCK_CONFIG])
    except (RpcError, DataStale):
        return None, LaunchBlind("launch block unreadable")
    if outcome.error_code in _SKIPPED_BLOCK_CODES or (
        outcome.error_code is None and outcome.result is None
    ):
        return None, None
    if outcome.error_code is not None or not isinstance(outcome.result, dict):
        return None, LaunchBlind("launch block unreadable")
    return outcome.result, None


def _tx_after_creation(
    tx: dict[str, Any], *, slot: int, index: int, creation_slot: int, creation_index: int
) -> bool:
    return slot != creation_slot or index >= creation_index


def _buys_in_block(
    block: dict[str, Any],
    *,
    slot: int,
    mint: str,
    curve: str,
    supply: int,
    creation_slot: int,
    creation_signature: str,
    creation_index: int | None,
) -> tuple[list[LaunchBuy], int | None, str | None]:
    buys: list[LaunchBuy] = []
    found_index = creation_index
    for index, tx in enumerate(_as_list(block.get("transactions"))):
        if not isinstance(tx, dict):
            return [], found_index, "launch block transaction is malformed"
        signature = _signature(tx)
        if slot == creation_slot and signature == creation_signature:
            found_index = index
        if found_index is None or not _tx_after_creation(
            tx, slot=slot, index=index, creation_slot=creation_slot, creation_index=found_index
        ):
            continue
        extracted, problem = _buys_from_tx(
            tx,
            mint=mint,
            curve=curve,
            supply=supply,
            slot=slot,
            creation_slot=creation_slot,
            tx_index=index,
        )
        if problem is not None:
            return [], found_index, problem
        buys.extend(extracted)
    return buys, found_index, None


async def _window_from_creation(
    rpc: RpcClient,
    *,
    mint: str,
    curve_account: str,
    supply: int,
    creator: str | None,
    signature: str,
    slot: int,
    tx: dict[str, Any],
    ahead: int,
) -> LaunchWindow | LaunchBlind:
    buys: list[LaunchBuy] = []
    creation_index: int | None = None
    saw_creation_block = False
    for offset in range(ahead + 1):
        block_slot = slot + offset
        block, blind = await _block(rpc, block_slot)
        if blind is not None:
            return blind
        if block is None:
            if offset == 0:
                return LaunchBlind("creation slot has no block")
            continue
        if offset == 0:
            saw_creation_block = True
        extracted, creation_index, problem = _buys_in_block(
            block,
            slot=block_slot,
            mint=mint,
            curve=curve_account,
            supply=supply,
            creation_slot=slot,
            creation_signature=signature,
            creation_index=creation_index,
        )
        if problem is not None:
            return LaunchBlind(problem)
        buys.extend(extracted)
    if not saw_creation_block or creation_index is None:
        return LaunchBlind("creation signature not found inside its block")
    return LaunchWindow(
        mint=mint,
        curve_account=curve_account,
        supply=supply,
        creation_signature=signature,
        creation_slot=slot,
        creator_ids=_creator_ids(tx, mint, creator),
        buys=tuple(buys),
    )


async def load_launch_window(
    rpc: RpcClient,
    mint: str,
    curve_account: str,
    *,
    creator: str | None = None,
    creation_signature: str | None = None,
    ahead: int = LAUNCH_AHEAD_SLOTS,
    signature_cap: int = MINT_SIGNATURE_CAP,
) -> LaunchWindow | LaunchBlind:
    """Read the launch window. ``creation_signature`` skips paging when the caller has one.

    A supplied signature is still verified as a successful create for ``mint``.
    A failed verification is blind; the function does not fall back to paging.
    """
    supply = await _supply(rpc, mint)
    if isinstance(supply, LaunchBlind):
        return supply
    if creation_signature is not None:
        created = await _creation_from_signature(rpc, mint, creation_signature)
    else:
        created = await _creation_from_history(rpc, mint, signature_cap)
    if isinstance(created, LaunchBlind):
        return created
    signature, slot, tx = created
    return await _window_from_creation(
        rpc,
        mint=mint,
        curve_account=curve_account,
        supply=supply,
        creator=creator,
        signature=signature,
        slot=slot,
        tx=tx,
        ahead=ahead,
    )
