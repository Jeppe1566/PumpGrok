"""`pumpgrok approve`: record a human paper approval phrase.

The phrase is `approve <ticket> <mint> <size> <slippage>` (constitution clause 2).
Recording it follows the onboarding gate, in this order: an interactive terminal,
the operator account that owns the operator key, and the exact phrase typed at
the prompt. `approved_by` is that account's `human:<name>` label. There is no
`--by` flag. A pipe, an agent, or a seat-shaped identity writes nothing.

The ticket must already be filled, status PENDING_HUMAN, and the same mint as
the phrase. A different size or mint is a different phrase and a new apr- id.
The row is ApprovalRecorded in the paper ledger. This verb does not arm live
trading and does not run when the effective mode is live.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Literal

from pumpgrok.cli.codes import EXIT_CONFIG, EXIT_LIVE, EXIT_OK
from pumpgrok.cli.errors import _say, _tool_error
from pumpgrok.cli.validators import _mint_approval_id, _utc_now
from pumpgrok.config.settings import Settings
from pumpgrok.core.approvals import parse_human_phrase, record_human_approval
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.paths import PAPER_LEDGER_PATH
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.ledger.tickets import canonical_ticket, ticket_mint_and_status
from pumpgrok.replay.clock import format_ts_utc
from pumpgrok.risk.killswitch import SEAT_RE
from pumpgrok.tools import ensure_paper_genesis

PENDING_HUMAN = "PENDING_HUMAN"
_VERB = "approve"


def _stdio_is_interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _operator_by() -> str:
    """Operator label, or OperatorChoiceError. Does not write approved_by."""
    if not _stdio_is_interactive():
        raise oc.OperatorChoiceError(
            "refused: an interactive terminal is required; agents and pipes cannot "
            "record approved_by"
        )
    by = oc.writer_identity(oc.OPERATOR_DIR)
    actor = by.removeprefix("human:")
    if not by.startswith("human:") or not actor.strip() or SEAT_RE.fullmatch(actor):
        raise oc.OperatorChoiceError(
            f"refused: self-approval is void; {by} is not a human who can record approved_by"
        )
    return by


def _confirm(phrase: str) -> None:
    """Require the operator to retype the approval phrase. Writes nothing."""
    _say(sys.stderr, f"Type exactly '{phrase}' to record this approval:")
    typed = input()
    if typed.strip() != phrase:
        raise oc.OperatorChoiceError("refused: confirmation did not match; nothing was recorded")


def _ticket_refusal(store: LedgerStore, ticket_id: str, mint: str) -> tuple[str, str] | None:
    """Refuse a missing ticket, a non-PENDING_HUMAN status, or a different mint."""
    row = canonical_ticket(store, ticket_id)
    if row is None:
        return ("ticket_missing", f"ticket does not exist: {ticket_id}")
    payload = row["payload"]
    stored_mint, status = ticket_mint_and_status(ticket_id, str(payload.get("text", "")))
    if status != PENDING_HUMAN:
        shown = status if status is not None else "unset"
        return (
            "ticket_not_pending",
            f"ticket {ticket_id} is {shown}, want {PENDING_HUMAN}",
        )
    if stored_mint != mint:
        return (
            "mint_mismatch",
            f"ticket {ticket_id} mint {stored_mint!r} does not match {mint!r}",
        )
    return None


def _record_phrase(
    args: argparse.Namespace,
    settings: Settings,
    *,
    by: str,
    phrase: str,
    kind: Literal["human_buy", "human_sell"],
) -> int:
    """Validate the filled ticket, require the typed phrase, and append the row."""
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        refusal = _ticket_refusal(store, args.ticket, args.mint)
        if refusal is not None:
            code, message = refusal
            return _tool_error(_VERB, code, message)
        try:
            _confirm(phrase)
        except oc.OperatorChoiceError as exc:
            _say(sys.stderr, str(exc))
            return EXIT_CONFIG
        now = _utc_now()
        try:
            record = parse_human_phrase(
                phrase,
                kind=kind,
                by=by,
                approval_id=_mint_approval_id(),
                at=now,
            )
        except ValueError as exc:
            return _tool_error(_VERB, "approval_refused", str(exc))
        record_human_approval(
            store,
            record,
            ts_utc=format_ts_utc(now.timestamp()),
            source="paper",
            correlation_id="desk",
        )
        recorded = {
            "ok": True,
            "approval_id": record.id,
            "kind": record.kind,
            "ticket_id": record.ticket_id,
            "approved_by": record.approved_by,
        }
    finally:
        store.close()
    _say(sys.stdout, json.dumps(recorded))
    return EXIT_OK


def approve_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Record one unconsumed paper ApprovalRecorded row and print its apr- id."""
    if settings.effective_mode != "paper":
        _say(
            sys.stderr,
            "refused: approve records a paper approval only and does not run in live mode",
        )
        return EXIT_LIVE
    try:
        by = _operator_by()
    except oc.OperatorChoiceError as exc:
        _say(sys.stderr, str(exc))
        return EXIT_CONFIG
    if not PAPER_LEDGER_PATH.exists():
        return _tool_error(_VERB, "ticket_missing", f"ticket does not exist: {args.ticket}")
    phrase = f"approve {args.ticket} {args.mint} {args.size} {args.slippage}"
    kind: Literal["human_buy", "human_sell"] = "human_buy" if args.side == "buy" else "human_sell"
    return _record_phrase(args, settings, by=by, phrase=phrase, kind=kind)
