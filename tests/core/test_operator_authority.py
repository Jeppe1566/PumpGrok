"""Operator authority is an Ed25519 SSHSIG over a canonical message.

Keys are generated in the test process. No private key is stored in the repo.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

import pumpgrok.core.operator_authority as authority
from operator_harness import TestOperator, current_test_operator, write_operator_pin
from pumpgrok.core.approvals import signed_payload_trusted
from pumpgrok.core.operator_authority import (
    OperatorAuthorityError,
    canonical_message,
    verify_message,
)
from pumpgrok.ledger.store import LedgerStore, recreate_ledger_db

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
EXPIRED = "2020-01-01T00:00:00Z"
FRESH = "2099-01-01T00:00:00Z"


def _fields(**overrides: str) -> dict[str, str]:
    base = {
        "ticket_id": "SOL-20261217-001",
        "side": "buy",
        "mint": "Mint1111111111111111111111111111111111111",
        "size_lamports": "100000000",
        "max_slippage_bps": "100",
        "nonce": "ab" * 16,
        "expires_at": FRESH,
        "approved_by": current_test_operator().label,
    }
    base.update(overrides)
    return base


def _message(**overrides: str) -> str:
    return canonical_message("ticket", _fields(**overrides))


def test_pinned_key_accepts_its_own_signature() -> None:
    operator = current_test_operator()
    message = _message()
    verified = verify_message(message, operator.sign(message), now=NOW)
    assert verified.approved_by == operator.label
    assert verified.fields["size_lamports"] == "100000000"


def test_forged_signature_is_rejected() -> None:
    message = _message()
    forged = TestOperator.generate().sign(message)
    with pytest.raises(OperatorAuthorityError, match="pinned public key"):
        verify_message(message, forged, now=NOW)


def test_wrong_key_is_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    operator = current_test_operator()
    message = _message()
    signature = operator.sign(message)
    other = TestOperator.generate()
    pin = tmp_path / "pin.json"
    other_pin = tmp_path / "other.json"
    write_operator_pin(other_pin, other)
    pin.write_text(other_pin.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(authority, "PIN_PATH", pin)
    with pytest.raises(OperatorAuthorityError, match="pinned"):
        verify_message(message, signature, now=NOW)


def test_wrong_namespace_is_rejected() -> None:
    operator = current_test_operator()
    message = _message()
    signature = operator.sign(message, namespace="other-namespace")
    with pytest.raises(OperatorAuthorityError, match="namespace"):
        verify_message(message, signature, now=NOW)


def test_expired_signature_is_rejected() -> None:
    operator = current_test_operator()
    message = _message(expires_at=EXPIRED, approved_by=operator.label)
    with pytest.raises(OperatorAuthorityError, match="expired"):
        verify_message(message, operator.sign(message), now=NOW)


def test_replayed_nonce_is_rejected(tmp_path: Path) -> None:
    operator = current_test_operator()
    message = _message()
    signature = operator.sign(message)
    verified = verify_message(message, signature, now=NOW)
    path = tmp_path / "ledger.sqlite"
    recreate_ledger_db(path)
    store = LedgerStore(path)
    try:
        store.append(
            ts_utc="2026-12-17T12:00:00Z",
            source="paper",
            correlation_id="desk",
            idempotency_key=f"approval|{verified.nonce}",
            type="ApprovalRecorded",
            payload={
                "source": "paper",
                "id": "apr-01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "kind": "human_buy",
                "approved_by": operator.label,
                "at": "2026-12-17T12:00:00Z",
                "ticket_id": verified.fields["ticket_id"],
                "mint": verified.fields["mint"],
                "size_lamports": int(verified.fields["size_lamports"]),
                "token_units": 0,
                "max_slippage_bps": int(verified.fields["max_slippage_bps"]),
                "raw_message": message.strip(),
                "signed_message": message,
                "signature": signature,
                "nonce": verified.nonce,
                "expires_at": verified.fields["expires_at"],
                "consumed": False,
            },
        )
        with pytest.raises(OperatorAuthorityError, match="already been used"):
            authority.assert_nonce_fresh(store, verified.nonce)
    finally:
        store.close()


def test_tampered_size_is_rejected() -> None:
    operator = current_test_operator()
    message = _message()
    signature = operator.sign(message)
    tampered = message.replace("size_lamports=100000000", "size_lamports=100000001")
    with pytest.raises(OperatorAuthorityError):
        verify_message(tampered, signature, now=NOW)


def test_unsigned_ledger_row_is_not_approved(tmp_path: Path) -> None:
    path = tmp_path / "ledger.sqlite"
    recreate_ledger_db(path)
    store = LedgerStore(path)
    try:
        payload = {
            "kind": "human_buy",
            "approved_by": "human:alice",
            "ticket_id": "SOL-20261217-001",
            "mint": "Mint1111111111111111111111111111111111111",
            "size_lamports": 100000000,
            "max_slippage_bps": 100,
            "signed_message": "",
            "signature": "",
            "nonce": "",
            "expires_at": "",
        }
        assert signed_payload_trusted(payload, now=NOW, store=store) is False
    finally:
        store.close()


def test_missing_public_key_is_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pin = tmp_path / "empty.json"
    pin.write_text(
        '{"scheme":"ssh-ed25519","namespace":"pumpgrok-approval","public_key":"","fingerprint":""}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(authority, "PIN_PATH", pin)
    operator = current_test_operator()
    message = canonical_message(
        "ticket",
        _fields(approved_by=operator.label),
    )
    with pytest.raises(OperatorAuthorityError, match="no operator public key"):
        verify_message(message, operator.sign(message), now=NOW)
