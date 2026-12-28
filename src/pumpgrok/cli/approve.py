"""`pumpgrok approve`: record a signed human paper approval.

The desk prints a canonical message (ticket, side, mint, size, slippage, nonce,
expiry). The operator signs it on their own PC with
``ssh-keygen -Y sign -n pumpgrok-approval`` and pastes the armor. The pinned
public key is the authority. A terminal and ``var/operator/operator.key`` are not.

The ticket must already be filled, status PENDING_HUMAN, and the same mint as
the message. The row stores the message and the signature. This verb does not
arm live trading and does not run when the effective mode is live.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from decimal import Decimal
from typing import Literal

from pumpgrok.cli.codes import EXIT_CONFIG, EXIT_LIVE, EXIT_OK
from pumpgrok.cli.errors import _say, _tool_error
from pumpgrok.cli.operator_io import accept_signature
from pumpgrok.cli.validators import _mint_approval_id, _utc_now, size_sol_to_lamports
from pumpgrok.config.settings import Settings
from pumpgrok.core.approvals import ApprovalRecord, record_human_approval
from pumpgrok.core.operator_authority import (
    OperatorAuthorityError,
    canonical_message,
    load_pin,
    new_nonce,
    verify_message,
)
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.paths import PAPER_LEDGER_PATH
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.ledger.tickets import canonical_ticket, ticket_mint_and_status
from pumpgrok.replay.clock import format_ts_utc
from pumpgrok.risk.killswitch import SEAT_RE
from pumpgrok.tools import ensure_paper_genesis

PENDING_HUMAN = "PENDING_HUMAN"
_VERB = "approve"


def _approval_message(args: argparse.Namespace, *, by: str, kind_side: str) -> str:
    """Canonical ticket message. Expires one day after the desk clock."""
    expires = _utc_now().replace(microsecond=0) + timedelta(days=1)
    fields = {
        "ticket_id": str(args.ticket),
        "side": kind_side,
        "mint": str(args.mint),
        "size_lamports": str(size_sol_to_lamports(Decimal(str(args.size)))),
        "max_slippage_bps": str(int(args.slippage)),
        "nonce": new_nonce(),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "approved_by": by,
    }
    return canonical_message("ticket", fields)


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


def _record_signed(
    args: argparse.Namespace,
    settings: Settings,
    *,
    by: str,
    message: str,
    signature: str,
    kind: Literal["human_buy", "human_sell"],
) -> int:
    """Validate the ticket and append the signed ApprovalRecorded row."""
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        refusal = _ticket_refusal(store, args.ticket, args.mint)
        if refusal is not None:
            code, detail = refusal
            return _tool_error(_VERB, code, detail)
        now = _utc_now()
        try:
            verified = verify_message(message, signature, now=now)
        except OperatorAuthorityError as exc:
            _say(sys.stderr, str(exc))
            return EXIT_CONFIG
        if verified.action != "ticket" or verified.fields["side"] != (
            "buy" if kind == "human_buy" else "sell"
        ):
            _say(sys.stderr, "refused: signature does not match this ticket")
            return EXIT_CONFIG
        try:
            record = ApprovalRecord(
                id=_mint_approval_id(),
                kind=kind,
                ticket_id=args.ticket,
                mint=args.mint,
                size_lamports=int(verified.fields["size_lamports"]),
                max_slippage_bps=int(verified.fields["max_slippage_bps"]),
                approved_by=by,
                raw_message=message.strip(),
                at=now,
                signed_message=message,
                signature=signature,
                nonce=verified.nonce,
                expires_at=verified.fields["expires_at"],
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


def _approve_ready(args: argparse.Namespace, settings: Settings) -> tuple[str, str] | int:
    """The operator label and side, or an exit code when the ticket cannot be signed."""
    if settings.effective_mode != "paper":
        _say(
            sys.stderr,
            "refused: approve records a paper approval only and does not run in live mode",
        )
        return EXIT_LIVE
    if load_pin() is None:
        _say(sys.stderr, "refused: no operator public key is pinned")
        return EXIT_CONFIG
    try:
        by = oc.writer_identity(oc.OPERATOR_DIR)
        actor = by.removeprefix("human:")
        if not actor.strip() or SEAT_RE.fullmatch(actor):
            raise oc.OperatorChoiceError(f"refused: self-approval is void; {by} is not a human")
    except oc.OperatorChoiceError as exc:
        _say(sys.stderr, str(exc))
        return EXIT_CONFIG
    if not PAPER_LEDGER_PATH.exists():
        return _tool_error(_VERB, "ticket_missing", f"ticket does not exist: {args.ticket}")
    preview = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(preview, settings.risk)
        refusal = _ticket_refusal(preview, args.ticket, args.mint)
    finally:
        preview.close()
    if refusal is not None:
        code, detail = refusal
        return _tool_error(_VERB, code, detail)
    side = "buy" if args.side == "buy" else "sell"
    return by, side


def approve_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Record one unconsumed paper ApprovalRecorded row and print its apr- id."""
    ready = _approve_ready(args, settings)
    if isinstance(ready, int):
        return ready
    by, side = ready
    kind: Literal["human_buy", "human_sell"] = "human_buy" if side == "buy" else "human_sell"
    try:
        message = _approval_message(args, by=by, kind_side=side)
        signature = accept_signature(message)
    except (OperatorAuthorityError, ValueError) as exc:
        return _tool_error(_VERB, "approval_refused", str(exc))
    except EOFError as exc:
        _say(sys.stderr, f"refused: {exc}")
        return EXIT_CONFIG
    return _record_signed(args, settings, by=by, message=message, signature=signature, kind=kind)
