"""Human paper approval phrase, and the ticket next/create flow it depends on.

`approve` records ApprovalRecorded only from an interactive operator terminal.
Agents cannot pass approved_by. A missing ticket, a ticket that is not
PENDING_HUMAN, or a different mint is refused. A later size is a new apr- id.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from operator_harness import current_test_operator
from pumpgrok.cli import EXIT_CONFIG, EXIT_LIVE, EXIT_OK, main, verbs_state
from pumpgrok.cli import approve as approve_cli
from pumpgrok.cli.codes import APPROVAL_RE
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.ledger.tickets import TicketAllocationFailed

MINT = "So11111111111111111111111111111111111111112"
OTHER_MINT = "So22222222222222222222222222222222222222222"
LEDGER = Path("var") / "ledger.sqlite"
LIVE_CONFIRMATION = Path("var") / "live_confirmation.json"


@pytest.fixture
def operator_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PUMPGROK_MODE", raising=False)
    monkeypatch.delenv("PUMPGROK_LIVE_ENABLE", raising=False)
    oc.init_key(Path("var") / "operator")
    return tmp_path


def _phrase(ticket: str, mint: str = MINT, size: str = "0.2", slippage: str = "100") -> str:
    return f"approve {ticket} {mint} {size} {slippage}"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _terminal(monkeypatch: pytest.MonkeyPatch, typed: str | None = None) -> None:
    """A pasted signature. ``typed`` other than the real message is a bad signature."""

    def _accept(message: str) -> str:
        if typed is not None and not typed.startswith("approve"):
            return "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
        return current_test_operator().sign(message)

    monkeypatch.setattr(approve_cli, "accept_signature", _accept)


def _no_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    def _accept(_message: str) -> str:
        raise EOFError("no signature was pasted")

    monkeypatch.setattr(approve_cli, "accept_signature", _accept)


def _approvals() -> list[dict]:
    store = LedgerStore(LEDGER)
    try:
        return [event for event in store.read(limit=None) if event["type"] == "ApprovalRecorded"]
    finally:
        store.close()


def _pending(
    capsys: pytest.CaptureFixture[str], mint: str = MINT, status: str = "PENDING_HUMAN"
) -> str:
    code, out, err = _run(["ticket", "next"], capsys)
    assert code == EXIT_OK, err
    ticket_id = json.loads(out)["ticket_id"]
    code, out, err = _run(
        ["ticket", "create", "--mint", mint, "--ticket", ticket_id, "--status", status],
        capsys,
    )
    assert code == EXIT_OK, err
    assert json.loads(out)["ticket_id"] == ticket_id
    return str(ticket_id)


def _key_text() -> str:
    return (Path("var") / "operator" / oc.KEY_NAME).read_text(encoding="utf-8")


def test_next_then_create_fills_the_reserved_id(
    operator_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _run(["ticket", "next"], capsys)
    assert code == EXIT_OK, err
    reserved = json.loads(out)["ticket_id"]
    code, out, _ = _run(["ticket", "list"], capsys)
    assert code == EXIT_OK
    assert json.loads(out)["tickets"].count(reserved) == 1

    code, out, err = _run(
        [
            "ticket",
            "create",
            "--mint",
            MINT,
            "--ticket",
            reserved,
            "--status",
            "PENDING_HUMAN",
        ],
        capsys,
    )
    assert code == EXIT_OK, err
    assert json.loads(out)["ticket_id"] == reserved
    code, out, _ = _run(["ticket", "list"], capsys)
    assert json.loads(out)["tickets"].count(reserved) == 1
    code, out, _ = _run(["ticket", "create", "--ticket", reserved, "--mint", MINT], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_taken"

    store = LedgerStore(LEDGER)
    try:
        notes = [
            event
            for event in store.read(types=["JournalNote"], limit=None)
            if event["payload"].get("refs") == [reserved]
        ]
    finally:
        store.close()
    assert len(notes) == 2
    assert {event["idempotency_key"] for event in notes} == {
        f"ticket-reserve:{reserved}",
        f"ticket:{reserved}",
    }
    filled = next(event for event in notes if event["idempotency_key"] == f"ticket:{reserved}")
    assert filled["payload"]["text"] == f"{reserved} {MINT} PENDING_HUMAN"


def test_next_does_not_reuse_an_id_when_create_allocates(
    operator_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(["ticket", "next"], capsys)
    reserved = json.loads(out)["ticket_id"]
    code, out, err = _run(["ticket", "create", "--mint", MINT], capsys)
    assert code == EXIT_OK, err
    created = json.loads(out)["ticket_id"]
    assert created != reserved
    code, out, err = _run(
        ["ticket", "create", "--mint", MINT, "--ticket", reserved, "--status", "PENDING_HUMAN"],
        capsys,
    )
    assert code == EXIT_OK, err
    assert json.loads(out)["ticket_id"] == reserved


def test_two_reservations_fill_without_sharing_an_id(
    operator_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(["ticket", "next"], capsys)
    first = json.loads(out)["ticket_id"]
    code, out, _ = _run(["ticket", "next"], capsys)
    second = json.loads(out)["ticket_id"]
    assert first != second
    assert int(second[-3:]) == int(first[-3:]) + 1
    for ticket_id in (first, second):
        code, _, err = _run(
            [
                "ticket",
                "create",
                "--mint",
                MINT,
                "--ticket",
                ticket_id,
                "--status",
                "PENDING_HUMAN",
            ],
            capsys,
        )
        assert code == EXIT_OK, err
    listed = json.loads(_run(["ticket", "list"], capsys)[1])["tickets"]
    assert listed.count(first) == 1
    assert listed.count(second) == 1


def test_captured_stdio_cannot_record_approved_by(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A missing signature records nothing. A captured pipe is not authority."""
    _no_terminal(monkeypatch)
    ticket_id = _pending(capsys)
    code, out, err = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert "signature" in err or "pinned" in err
    assert out == ""
    assert _approvals() == []


def test_noninteractive_approve_writes_no_approval(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)
    _no_terminal(monkeypatch)
    code, out, err = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert "signature" in err or "pinned" in err
    assert out == ""
    assert _approvals() == []
    assert _key_text() not in err


def test_approve_without_an_operator_key_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    empty = tmp_path / "empty-pin.json"
    empty.write_text('{"public_key": "", "fingerprint": ""}\n', encoding="utf-8")
    monkeypatch.setattr("pumpgrok.core.operator_authority.PIN_PATH", empty)
    _terminal(monkeypatch, typed="approve SOL-20260201-001 " + MINT + " 0.2 100")
    code, _out, err = _run(["approve", "SOL-20260201-001", MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert "public key" in err
    assert not LEDGER.exists()


def test_wrong_confirmation_phrase_writes_nothing(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)
    _terminal(monkeypatch, typed="yes")
    code, out, err = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert "signature" in err
    assert out == ""
    assert _approvals() == []


def test_by_flag_cannot_set_approved_by(
    operator_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _run(
        ["approve", "SOL-20260201-001", MINT, "0.2", "100", "--by", "human:bot-04-sniper"],
        capsys,
    )
    assert code == EXIT_CONFIG
    assert "unrecognized" in err
    assert "--by" in err
    assert out == ""
    assert not LEDGER.exists()


def test_self_approval_is_void(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)
    monkeypatch.setattr(
        approve_cli.oc, "writer_identity", lambda operator_dir=None: "human:bot-04-sniper"
    )

    def _prompt_is_a_bug() -> str:
        raise AssertionError("a seat must not be prompted to approve")

    monkeypatch.setattr("builtins.input", _prompt_is_a_bug)
    code, out, err = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert "self-approval is void" in err
    assert out == ""
    assert _approvals() == []


def test_missing_ticket_is_refused(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _prompt_is_a_bug() -> str:
        raise AssertionError("a missing ticket must not prompt")

    monkeypatch.setattr("builtins.input", _prompt_is_a_bug)
    code, out, err = _run(["approve", "SOL-20260201-001", MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_missing"
    assert err
    assert not LEDGER.exists()


def test_reservation_alone_is_not_an_approvable_ticket(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = _run(["ticket", "next"], capsys)
    ticket_id = json.loads(out)["ticket_id"]
    monkeypatch.setattr("builtins.input", lambda: _phrase(ticket_id))
    code, out, _ = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_missing"
    assert _approvals() == []


def test_ticket_not_pending_human_is_refused(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys, status="PENDING_RISK")
    monkeypatch.setattr("builtins.input", lambda: _phrase(ticket_id))
    code, out, _ = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_not_pending"
    assert _approvals() == []


def test_mint_mismatch_is_refused(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys, mint=MINT)
    monkeypatch.setattr("builtins.input", lambda: _phrase(ticket_id, mint=OTHER_MINT))
    code, out, _ = _run(["approve", ticket_id, OTHER_MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "mint_mismatch"
    assert _approvals() == []
    store = LedgerStore(LEDGER)
    try:
        filled = store.by_key(f"ticket:{ticket_id}")
    finally:
        store.close()
    assert filled is not None
    assert MINT in filled["payload"]["text"]
    assert OTHER_MINT not in filled["payload"]["text"]


def test_operator_records_buy_approval_and_prints_apr_id(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)
    phrase = _phrase(ticket_id)
    _terminal(monkeypatch, typed=phrase)
    code, out, err = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_OK, err
    payload = json.loads(out)
    assert APPROVAL_RE.fullmatch(payload["approval_id"])
    assert payload["ok"] is True
    assert payload["kind"] == "human_buy"
    assert payload["ticket_id"] == ticket_id

    assert payload["approved_by"] == current_test_operator().label
    assert not payload["approved_by"].removeprefix("human:").startswith("bot-")
    rows = _approvals()
    assert len(rows) == 1
    body = rows[0]["payload"]
    assert body["id"] == payload["approval_id"]
    assert body["kind"] == "human_buy"
    assert body["approved_by"] == payload["approved_by"]
    assert body["signature"]
    assert ticket_id in body["signed_message"]
    assert "size_lamports=200000000" in body["signed_message"]
    assert body["consumed"] is False
    assert body["size_lamports"] == 200_000_000
    assert body["max_slippage_bps"] == 100
    assert body["source"] == "paper"
    assert rows[0]["idempotency_key"] == f"approval|{payload['approval_id']}"
    assert _key_text() not in out + err
    assert not LIVE_CONFIRMATION.exists()


def test_changed_size_records_a_new_approval(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)
    _terminal(monkeypatch, typed=_phrase(ticket_id, size="0.2"))
    first = json.loads(_run(["approve", ticket_id, MINT, "0.2", "100"], capsys)[1])
    _terminal(monkeypatch, typed=_phrase(ticket_id, size="0.5"))
    second = json.loads(_run(["approve", ticket_id, MINT, "0.5", "100"], capsys)[1])
    assert first["approval_id"] != second["approval_id"]
    rows = _approvals()
    assert [row["payload"]["id"] for row in rows] == [
        first["approval_id"],
        second["approval_id"],
    ]
    assert rows[0]["payload"]["size_lamports"] == 200_000_000
    assert "size_lamports=200000000" in rows[0]["payload"]["signed_message"]
    assert "size_lamports=500000000" in rows[1]["payload"]["signed_message"]
    assert rows[1]["payload"]["size_lamports"] == 500_000_000


def test_sell_phrase_records_human_sell(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)
    phrase = _phrase(ticket_id)
    _terminal(monkeypatch, typed=phrase)
    code, out, err = _run(["approve", ticket_id, MINT, "0.2", "100", "--side", "sell"], capsys)
    assert code == EXIT_OK, err
    payload = json.loads(out)
    assert payload["kind"] == "human_sell"
    assert _approvals()[0]["payload"]["kind"] == "human_sell"
    assert "side=sell" in _approvals()[0]["payload"]["signed_message"]


def test_live_mode_records_nothing(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("builtins.input", lambda: "should-not-be-read")
    code, out, err = _run(
        ["approve", "SOL-20260201-001", MINT, "0.2", "100", "--mode", "live"], capsys
    )
    assert code == EXIT_LIVE
    assert "does not run in live mode" in err
    assert "apr-" not in out
    assert not LEDGER.exists()
    assert not LIVE_CONFIRMATION.exists()
    assert os.environ.get("PUMPGROK_LIVE_ENABLE") is None


def test_phrase_parser_refusal_writes_nothing(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ticket_id = _pending(capsys)

    def _refuse(*_args: object, **_kwargs: object) -> None:
        raise ValueError("bad approval phrase: forced")

    monkeypatch.setattr(approve_cli, "canonical_message", _refuse)
    _terminal(monkeypatch, typed=_phrase(ticket_id))
    code, out, _ = _run(["approve", ticket_id, MINT, "0.2", "100"], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "approval_refused"
    assert _approvals() == []


def test_allocate_failure_is_a_tool_error(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _fail(*_args: object, **_kwargs: object) -> str:
        raise TicketAllocationFailed("could not allocate a ticket for 20261213")

    monkeypatch.setattr(verbs_state, "allocate_ticket", _fail)
    code, out, _ = _run(["ticket", "create", "--mint", MINT], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_allocation_failed"


def test_reserve_failure_is_a_tool_error(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _fail(*_args: object, **_kwargs: object) -> str:
        raise TicketAllocationFailed("could not reserve a ticket for 20261213")

    monkeypatch.setattr(verbs_state, "reserve_ticket", _fail)
    code, out, _ = _run(["ticket", "next"], capsys)
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_allocation_failed"


def test_create_unique_collision_is_ticket_taken(
    operator_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = _run(["ticket", "next"], capsys)
    ticket_id = json.loads(out)["ticket_id"]

    def _collide(*_args: object, **_kwargs: object) -> dict:
        raise sqlite3.IntegrityError("unique")

    monkeypatch.setattr(LedgerStore, "append", _collide)
    code, out, _ = _run(
        ["ticket", "create", "--mint", MINT, "--ticket", ticket_id, "--status", "PENDING_HUMAN"],
        capsys,
    )
    assert code == EXIT_CONFIG
    assert json.loads(out)["code"] == "ticket_taken"


def test_module_entrypoint_without_terminal_writes_nothing(tmp_path: Path) -> None:
    """A real subprocess has no terminal: the agent path cannot record approved_by."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("PUMPGROK_")}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from pumpgrok.cli import main; sys.exit(main(sys.argv[1:]))",
            "approve",
            "SOL-20260201-001",
            MINT,
            "0.2",
            "100",
        ],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == EXIT_CONFIG
    assert "public key" in result.stderr or "signature" in result.stderr
    assert "apr-" not in result.stdout
    assert not (tmp_path / "var").exists()
