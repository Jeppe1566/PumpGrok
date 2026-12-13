"""SOL-YYYYMMDD-NNN ticket allocation over JournalNote rows (R29, R33).

A filled ticket is a ``JournalNote`` with ``note_kind=ticket`` and idempotency
key ``ticket:<id>``. ``ticket next`` only reserves the next id
(``ticket-reserve:<id>``, text ``<id> reserved``). ``ticket create`` fills that
reservation, or writes a new filled row when the id is still free. A second
filled row for the same id is refused. NNN is one plus the highest NNN already
stored for the day, counting reservations and filled tickets, so the two never
share an id. Allocation goes through ``append_batch`` — the single atomic
path — with a deterministic idempotency key, so two concurrent allocators
cannot take the same number: the loser sees a UNIQUE violation, recounts, and
takes the next number.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from pumpgrok.core.errors import PumpgrokError
from pumpgrok.ledger.store import LedgerStore

TICKET_RE = re.compile(r"^SOL-(\d{8})-(\d{3})$")
MAX_ATTEMPTS = 10
RESERVATION_MARK = "reserved"
_BASE58 = frozenset("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_STATUS_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def reservation_key(ticket_id: str) -> str:
    """Idempotency key for a ``ticket next`` reservation. Not a filled ticket."""
    return f"ticket-reserve:{ticket_id}"


def filled_ticket_key(ticket_id: str) -> str:
    """Idempotency key for the one filled ticket row ``ticket create`` writes."""
    return f"ticket:{ticket_id}"


class TicketAllocationFailed(PumpgrokError):
    """Ticket allocation lost the idempotency race too many times."""

    code = "ticket_allocation_failed"


def day_ticket_count(store: LedgerStore, compact_day: str) -> int:
    """Count ticket rows whose payload carries a ticket id for the day."""
    row = store._db.execute(
        "SELECT COUNT(*) FROM events WHERE type = 'JournalNote' AND payload_json LIKE ?;",
        (f"%SOL-{compact_day}-%",),
    ).fetchone()
    return int(row[0])


def day_max_ticket_number(store: LedgerStore, compact_day: str) -> int:
    """Highest NNN among the day's stored ticket ids; 0 when the day has none."""
    prefix = f"SOL-{compact_day}-"
    rows = store._db.execute(
        "SELECT payload_json FROM events WHERE type = 'JournalNote' AND payload_json LIKE ?;",
        (f"%{prefix}%",),
    ).fetchall()
    highest = 0
    for (payload_json,) in rows:
        payload = json.loads(payload_json)
        if payload.get("note_kind") != "ticket":
            continue
        refs = payload.get("refs") or []
        ticket_id = str(refs[0]) if refs else ""
        if ticket_id.startswith(prefix) and TICKET_RE.fullmatch(ticket_id):
            highest = max(highest, int(ticket_id[len(prefix) :]))
    return highest


def allocate_ticket(
    store: LedgerStore,
    *,
    ts_utc: str,
    source: str,
    correlation_id: str,
    seat: str,
    title: str,
) -> str:
    """Allocate the next ``SOL-YYYYMMDD-NNN`` id for the UTC day and store it.

    Returns the ticket id; the stored JournalNote carries it in ``refs[0]``.
    """
    compact_day = ts_utc[:10].replace("-", "")
    for _ in range(MAX_ATTEMPTS):
        ticket_id = f"SOL-{compact_day}-{day_max_ticket_number(store, compact_day) + 1:03d}"
        row: dict[str, Any] = {
            "ts_utc": ts_utc,
            "source": source,
            "correlation_id": correlation_id,
            "idempotency_key": filled_ticket_key(ticket_id),
            "type": "JournalNote",
            "payload": {
                "source": source,
                "seat": seat,
                "note_kind": "ticket",
                "text": f"{ticket_id} {title}",
                "refs": [ticket_id],
            },
        }
        try:
            store.append_batch([row])
        except sqlite3.IntegrityError:
            continue
        return ticket_id
    raise TicketAllocationFailed(f"could not allocate a ticket for {compact_day}")


def _mint_token(token: str) -> bool:
    return 32 <= len(token) <= 44 and all(char in _BASE58 for char in token)


def _status_token(token: str) -> bool:
    return len(token) < 32 and _STATUS_RE.fullmatch(token) is not None


def ticket_mint_and_status(ticket_id: str, text: str) -> tuple[str | None, str | None]:
    """Mint and status from a filled ticket line ``{id} {mint} {status}``.

    A token is a mint when it is 32-44 base58 characters. A token is a status
    when it is a short uppercase word such as ``PENDING_HUMAN``. Titles such as
    ``lead`` carry neither.
    """
    prefix = f"{ticket_id} "
    if not text.startswith(prefix):
        return (None, None)
    parts = text[len(prefix) :].split()
    mint: str | None = None
    if parts and _mint_token(parts[0]):
        mint = parts[0]
        parts = parts[1:]
    status = parts[0] if len(parts) == 1 and _status_token(parts[0]) else None
    return (mint, status)


def canonical_ticket(store: LedgerStore, ticket_id: str) -> dict[str, Any] | None:
    """The filled ticket row for ``ticket_id``.

    A reservation from ``ticket next`` is not a filled ticket and returns None.
    """
    row = store.by_key(filled_ticket_key(ticket_id))
    if row is None:
        return None
    payload = row.get("payload")
    if not isinstance(payload, dict) or payload.get("note_kind") != "ticket":
        return None
    refs = payload.get("refs") or []
    if not refs or str(refs[0]) != ticket_id:
        return None
    return row


def reserve_ticket(
    store: LedgerStore,
    *,
    ts_utc: str,
    source: str,
    correlation_id: str,
    seat: str,
) -> str:
    """Reserve the next ``SOL-YYYYMMDD-NNN`` id without filling a ticket.

    The row is a JournalNote so the id counts toward the day's high-water
    mark. ``ticket create`` writes the filled row under ``ticket:<id>``.
    """
    compact_day = ts_utc[:10].replace("-", "")
    for _ in range(MAX_ATTEMPTS):
        ticket_id = f"SOL-{compact_day}-{day_max_ticket_number(store, compact_day) + 1:03d}"
        row: dict[str, Any] = {
            "ts_utc": ts_utc,
            "source": source,
            "correlation_id": correlation_id,
            "idempotency_key": reservation_key(ticket_id),
            "type": "JournalNote",
            "payload": {
                "source": source,
                "seat": seat,
                "note_kind": "ticket",
                "text": f"{ticket_id} {RESERVATION_MARK}",
                "refs": [ticket_id],
            },
        }
        try:
            store.append_batch([row])
        except sqlite3.IntegrityError:
            continue
        return ticket_id
    raise TicketAllocationFailed(f"could not reserve a ticket for {compact_day}")
