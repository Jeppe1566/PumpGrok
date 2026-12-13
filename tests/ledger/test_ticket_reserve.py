"""Reservation ids stay out of the filled-ticket key until create fills them."""

from __future__ import annotations

from pathlib import Path

import pytest

from pumpgrok.ledger.store import LedgerStore
from pumpgrok.ledger.tickets import (
    TicketAllocationFailed,
    allocate_ticket,
    canonical_ticket,
    reserve_ticket,
    ticket_mint_and_status,
)

MINT = "So11111111111111111111111111111111111111112"
TS = "2026-02-01T00:00:00.000000Z"


def _store(tmp_path: Path) -> LedgerStore:
    store = LedgerStore(str(tmp_path / "ledger.sqlite"))
    store.set_meta("initial_equity_lamports", "1000")
    return store


def test_reserve_then_allocate_uses_the_next_number(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        reserved = reserve_ticket(store, ts_utc=TS, source="paper", correlation_id="t", seat="desk")
        filled = allocate_ticket(
            store, ts_utc=TS, source="paper", correlation_id="t", seat="desk", title="lead"
        )
        assert reserved == "SOL-20260201-001"
        assert filled == "SOL-20260201-002"
        assert canonical_ticket(store, reserved) is None
        assert canonical_ticket(store, filled) is not None
        assert store.by_key(f"ticket-reserve:{reserved}") is not None
    finally:
        store.close()


def test_stuck_reservation_key_fails_closed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        store.append(
            ts_utc=TS,
            source="paper",
            correlation_id="t",
            idempotency_key="ticket-reserve:SOL-20260201-001",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": "desk",
                "note_kind": "note",
                "text": "blocker",
                "refs": [],
            },
        )
        with pytest.raises(TicketAllocationFailed, match="could not reserve"):
            reserve_ticket(store, ts_utc=TS, source="paper", correlation_id="t", seat="desk")
    finally:
        store.close()


@pytest.mark.parametrize(
    ("text", "mint", "status"),
    [
        (f"SOL-20260201-001 {MINT} PENDING_HUMAN", MINT, "PENDING_HUMAN"),
        (f"SOL-20260201-001 {MINT}", MINT, None),
        ("SOL-20260201-001 PENDING_HUMAN", None, "PENDING_HUMAN"),
        ("SOL-20260201-001 lead", None, None),
        ("SOL-20260201-001 reserved", None, None),
        (f"other {MINT} PENDING_HUMAN", None, None),
        (f"SOL-20260201-001 {MINT} PENDING_HUMAN extra", MINT, None),
    ],
)
def test_ticket_mint_and_status(text: str, mint: str | None, status: str | None) -> None:
    assert ticket_mint_and_status("SOL-20260201-001", text) == (mint, status)


def test_day_max_ignores_non_tickets_and_bad_refs(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        store.append(
            ts_utc=TS,
            source="paper",
            correlation_id="t",
            idempotency_key="note-with-id",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": "desk",
                "note_kind": "note",
                "text": "mentions SOL-20260201-001 only in prose",
                "refs": [],
            },
        )
        store.append(
            ts_utc=TS,
            source="paper",
            correlation_id="t",
            idempotency_key="ticket-empty-refs",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": "desk",
                "note_kind": "ticket",
                "text": "SOL-20260201-009 missing refs",
                "refs": [],
            },
        )
        store.append(
            ts_utc=TS,
            source="paper",
            correlation_id="t",
            idempotency_key="ticket-bad-ref",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": "desk",
                "note_kind": "ticket",
                "text": "SOL-20260201-008 bad ref",
                "refs": ["SOL-20260201-8"],
            },
        )
        reserved = reserve_ticket(store, ts_utc=TS, source="paper", correlation_id="t", seat="desk")
        assert reserved == "SOL-20260201-001"
    finally:
        store.close()


def test_canonical_ticket_rejects_a_non_ticket_and_a_mismatched_ref(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        store.append(
            ts_utc=TS,
            source="paper",
            correlation_id="t",
            idempotency_key="ticket:SOL-20260201-001",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": "desk",
                "note_kind": "note",
                "text": "not a ticket",
                "refs": ["SOL-20260201-001"],
            },
        )
        assert canonical_ticket(store, "SOL-20260201-001") is None
        store.append(
            ts_utc=TS,
            source="paper",
            correlation_id="t",
            idempotency_key="ticket:SOL-20260201-002",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": "desk",
                "note_kind": "ticket",
                "text": "SOL-20260201-002 mismatch",
                "refs": ["SOL-20260201-009"],
            },
        )
        assert canonical_ticket(store, "SOL-20260201-002") is None
    finally:
        store.close()
