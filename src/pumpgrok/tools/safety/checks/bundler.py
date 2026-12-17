"""bundler_cluster: insider structure visible inside the launch slot window.

Thresholds are constants in this module. The safety config file belongs to
RISK, so the report does not read them from ``SafetyThresholds`` yet.

A shared fee payer, or adjacent buys that tip the same Jito account, warns
once the linked wallets bought ``WARN_CLUSTER_PCT`` of supply and fails at
``FAIL_CLUSTER_PCT``. One transaction that buys for several wallets, the
creator paying for someone else's buy, and a third-party account close inside
a buy fail at any positive size. Those are not ambiguous.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from itertools import pairwise
from typing import Literal

from pumpgrok.tools.onchain.launch_block import LaunchBuy, LaunchWindow
from pumpgrok.tools.safety.checks import CheckResult

WARN_CLUSTER_PCT = Decimal("2")
FAIL_CLUSTER_PCT = Decimal("10")

_HUNDRED = Decimal(100)


@dataclass(frozen=True, slots=True)
class _Signal:
    level: Literal["warn", "fail"]
    name: str
    pct: Decimal


def _pct(amount: int, supply: int) -> Decimal:
    return (Decimal(amount) * _HUNDRED) / Decimal(supply)


def _level_for_pct(pct: Decimal) -> Literal["warn", "fail"] | None:
    if pct >= FAIL_CLUSTER_PCT:
        return "fail"
    if pct >= WARN_CLUSTER_PCT:
        return "warn"
    return None


def _shared_fee_payers(window: LaunchWindow) -> list[_Signal]:
    grouped: dict[str, dict[str, int]] = {}
    for buy in window.buys:
        buyers = grouped.setdefault(buy.fee_payer, {})
        buyers[buy.buyer] = buyers.get(buy.buyer, 0) + buy.token_amount
    signals: list[_Signal] = []
    for buyers in grouped.values():
        if len(buyers) < 2:
            continue
        level = _level_for_pct(_pct(sum(buyers.values()), window.supply))
        if level is not None:
            signals.append(
                _Signal(level, "shared_fee_payer", _pct(sum(buyers.values()), window.supply))
            )
    return signals


def _multi_buyer(window: LaunchWindow) -> list[_Signal]:
    grouped: dict[str, dict[str, int]] = {}
    for buy in window.buys:
        buyers = grouped.setdefault(buy.signature, {})
        buyers[buy.buyer] = buyers.get(buy.buyer, 0) + buy.token_amount
    return [
        _Signal("fail", "multi_buyer_tx", _pct(sum(buyers.values()), window.supply))
        for buyers in grouped.values()
        if len(buyers) >= 2 and sum(buyers.values()) > 0
    ]


def _creator_paid(window: LaunchWindow) -> list[_Signal]:
    signals: list[_Signal] = []
    for buy in window.buys:
        if buy.fee_payer not in window.creator_ids or buy.buyer in window.creator_ids:
            continue
        if buy.token_amount > 0:
            signals.append(_Signal("fail", "creator_paid", _pct(buy.token_amount, window.supply)))
    return signals


def _closes(window: LaunchWindow) -> list[_Signal]:
    return [
        _Signal("fail", "close_in_buy", _pct(buy.token_amount, window.supply))
        for buy in window.buys
        if buy.close_counterparties and buy.token_amount > 0
    ]


def _adjacent_pairs(buys: tuple[LaunchBuy, ...]) -> list[tuple[LaunchBuy, LaunchBuy]]:
    ordered = sorted(buys, key=lambda buy: (buy.slot, buy.tx_index, buy.signature, buy.buyer))
    return [
        (left, right)
        for left, right in pairwise(ordered)
        if left.buyer != right.buyer
        and left.slot == right.slot
        and right.tx_index - left.tx_index == 1
    ]


def _jito_adjacent(window: LaunchWindow) -> list[_Signal]:
    signals: list[_Signal] = []
    for left, right in _adjacent_pairs(window.buys):
        if not (left.jito_tip_accounts & right.jito_tip_accounts):
            continue
        pct = _pct(left.token_amount + right.token_amount, window.supply)
        level = _level_for_pct(pct)
        if level is not None:
            signals.append(_Signal(level, "jito_adjacent", pct))
    return signals


def _signals(window: LaunchWindow) -> list[_Signal]:
    return [
        *_shared_fee_payers(window),
        *_multi_buyer(window),
        *_creator_paid(window),
        *_closes(window),
        *_jito_adjacent(window),
    ]


def _worst(signals: list[_Signal]) -> _Signal | None:
    fails = [signal for signal in signals if signal.level == "fail"]
    if fails:
        return fails[0]
    return signals[0] if signals else None


def assess_bundler(window: LaunchWindow) -> CheckResult:
    """Score one verified launch window. Blind is the reader's job, not this function's."""
    chosen = _worst(_signals(window))
    if chosen is None:
        return CheckResult(
            id="bundler_cluster",
            status="pass",
            value="clear",
            threshold=f"fail_pct={FAIL_CLUSTER_PCT}",
            reason=(
                "launch window has no shared fee payer, multi-buyer transaction, "
                "creator-paid buy, in-buy account close, or adjacent Jito tip"
            ),
        )
    threshold = FAIL_CLUSTER_PCT if chosen.level == "fail" else WARN_CLUSTER_PCT
    return CheckResult(
        id="bundler_cluster",
        status=chosen.level,
        value=f"{chosen.name}:{chosen.pct}",
        threshold=f"{chosen.level}_pct={threshold}",
        reason=f"{chosen.name} links launch buyers holding {chosen.pct} percent of supply",
    )


def blind_bundler(reason: str) -> CheckResult:
    """A window that could not be proved. The report treats this as KILL."""
    return CheckResult(
        id="bundler_cluster",
        status="blind",
        value=None,
        threshold=None,
        reason=reason,
    )
