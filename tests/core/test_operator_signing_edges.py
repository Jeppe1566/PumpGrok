"""Edge paths for operator signing: bad messages, the legacy HMAC reader, and the pin file."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import zlib
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from operator_harness import current_test_operator
from pumpgrok.cli import EXIT_CONFIG, EXIT_OK, main, verbs_ops
from pumpgrok.cli import onboarding as onboarding_cli
from pumpgrok.cli.errors import UsageError
from pumpgrok.cli.operator_io import accept_signature as read_pasted_signature
from pumpgrok.config.settings import load_settings
from pumpgrok.core import operator_authority as authority
from pumpgrok.core.approvals import (
    ApprovalRecord,
    _payload_matches_action,
    require_signed_approval,
    signed_payload_trusted,
)
from pumpgrok.core.operator_authority import (
    OperatorAuthorityError,
    assert_nonce_fresh,
    canonical_message,
    legacy_key_paths,
    load_pin,
    pack_signature,
    parse_message,
    parse_public_key_line,
    verify_message,
)
from pumpgrok.doctor import authority_lines
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.tools import ensure_paper_genesis

NOW = datetime(2026, 6, 1, tzinfo=UTC)
FAR = "2099-01-01T00:00:00Z"


def _fields(**extra: str) -> dict[str, str]:
    operator = current_test_operator()
    body = {
        "ticket_id": "SOL-20260601-001",
        "side": "buy",
        "mint": "Mint1111111111111111111111111111111111111",
        "size_lamports": "100",
        "max_slippage_bps": "50",
        "nonce": "ab" * 16,
        "expires_at": FAR,
        "approved_by": operator.label,
    }
    body.update(extra)
    return body


def test_parse_rejects_noncanonical_messages() -> None:
    operator = current_test_operator()
    good = canonical_message("ticket", _fields())
    with pytest.raises(OperatorAuthorityError, match="not canonical"):
        parse_message(good.rstrip("\n"))
    with pytest.raises(OperatorAuthorityError, match="header"):
        parse_message("nope\naction=ticket\n")
    with pytest.raises(OperatorAuthorityError, match="action"):
        parse_message("pumpgrok-approval v1\naction=nope\n")
    unsorted = good.replace("expires_at=", "zzz=").replace("nonce=", "expires_at=")
    with pytest.raises(OperatorAuthorityError):
        parse_message(unsorted)
    with pytest.raises(OperatorAuthorityError, match="unknown operator action"):
        canonical_message("nope", _fields())
    with pytest.raises(OperatorAuthorityError, match="fields mismatch"):
        canonical_message("ticket", {"ticket_id": "SOL-20260601-001"})
    with pytest.raises(OperatorAuthorityError, match="bad message value"):
        canonical_message("ticket", _fields(mint="has=equals"))
    with pytest.raises(OperatorAuthorityError, match="side"):
        parse_message(canonical_message("ticket", _fields(side="hold")))
    with pytest.raises(OperatorAuthorityError, match="size_lamports"):
        parse_message(canonical_message("ticket", _fields(size_lamports="1.5")))
    with pytest.raises(OperatorAuthorityError, match="notional"):
        go_live = {
            "config_hash": "ab" * 32,
            "notional_cap_lamports": "nope",
            "ledger_id": "ledger",
            "nonce": "ab" * 16,
            "expires_at": FAR,
            "approved_by": operator.label,
        }
        parse_message(canonical_message("go_live", go_live))
    with pytest.raises(OperatorAuthorityError, match="port"):
        parse_message(
            canonical_message(
                "rpc",
                {
                    "scheme": "https",
                    "host": "rpc.example",
                    "port": "https",
                    "nonce": "ab" * 16,
                    "expires_at": FAR,
                    "approved_by": operator.label,
                },
            )
        )
    naive = datetime(2026, 6, 1)
    message = canonical_message("ticket", _fields())
    with pytest.raises(OperatorAuthorityError, match="timezone-aware"):
        verify_message(message, operator.sign(message), now=naive)


def test_public_key_and_signature_blobs_fail_closed() -> None:
    with pytest.raises(OperatorAuthorityError, match="ssh-ed25519"):
        parse_public_key_line("ssh-rsa AAAA")
    with pytest.raises(OperatorAuthorityError, match="base64"):
        parse_public_key_line("ssh-ed25519 !!!")
    with pytest.raises(OperatorAuthorityError, match="wrong length"):
        pack_signature(b"\x00" * 31, b"\x00" * 64)
    message = canonical_message("ticket", _fields())
    with pytest.raises(OperatorAuthorityError, match="armor"):
        verify_message(message, "not a signature\n", now=NOW)
    with pytest.raises(OperatorAuthorityError, match="nonce"):
        assert_nonce_fresh(_Empty(), "short")
    message = canonical_message("ticket", _fields())
    with pytest.raises(OperatorAuthorityError, match="already been used"):
        assert_nonce_fresh(_Empty(), "ab" * 16, extra_messages=["not a message", message])


def test_legacy_hmac_grants_are_listed_and_not_authority(tmp_path: Path) -> None:
    directory = tmp_path / "operator"
    oc.init_key(directory)
    key = (directory / "operator.key").read_bytes()
    payload = {
        "v": 1,
        "kind": "tool",
        "seat": "bot-01-scout",
        "tool": "desk.doctor",
        "decision": "allow",
    }
    body = {
        "scope": "bot-01-scout|desk.doctor",
        "by": "human:op",
        "ts_utc": "2026-01-01T00:00:00Z",
        "idempotency_key": "legacy-1",
        "keys_changed": ["operator_choice:bot-01-scout|desk.doctor"],
        "digest": oc._digest(payload),
        "payload": payload,
    }
    body["mac"] = oc._mac(key, {name: value for name, value in body.items() if name != "mac"})
    choices = directory / "choices.jsonl"
    choices.write_text(json.dumps(body) + "\n", encoding="utf-8")
    assert oc.legacy_grant_items(directory) == ["tool:bot-01-scout:desk.doctor:allow"]
    choices.write_text("{not json\n", encoding="utf-8")
    assert oc.legacy_grant_items(directory) == []
    short = directory / "operator.key"
    short.write_bytes(b"tiny")
    os.chmod(short, 0o600)
    assert oc.legacy_grant_items(directory) == []


def test_endpoint_and_label_helpers() -> None:
    chosen = oc.canonical_endpoint("HTTPS://RPC.Example:8443/path?q=1")
    assert (chosen.scheme, chosen.host, chosen.port) == ("https", "rpc.example", 8443)
    with pytest.raises(ValueError, match="scheme"):
        oc.canonical_endpoint("ftp://rpc.example")
    with pytest.raises(ValueError, match="host"):
        oc.canonical_endpoint("https://")
    assert oc.operator_label(os.getuid()).startswith("human:")
    assert oc.operator_label(2**31 - 1).startswith("human:uid")


def test_grant_batch_imports_and_replay_is_refused(tmp_path: Path) -> None:
    operator = current_test_operator()
    store = LedgerStore(tmp_path / "ledger.sqlite")
    try:
        message = operator.message(
            "grant_batch",
            {"items": "tool:bot-01-scout:desk.doctor:allow,autonomy:autonomous-paper"},
        )
        recorded = oc.record_grant_batch(
            store,
            now=NOW,
            message=message,
            signature=operator.sign(message),
            operator_dir=tmp_path / "operator",
        )
        assert recorded["scope"] == "grant_batch"
        decisions = oc.read_authority(tmp_path / "operator", store.path, now=NOW)
        assert decisions["autonomy"].payload["policy"] == "autonomous-paper"
        assert decisions["autonomy"].bound is True
        with pytest.raises(oc.OperatorChoiceError, match="already been used"):
            oc.record_grant_batch(
                store,
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=tmp_path / "operator",
            )
        with pytest.raises(oc.OperatorChoiceError, match="not a grant batch"):
            other = operator.message("autonomy", {"policy": "manual-ticket"})
            oc.record_grant_batch(
                store,
                now=NOW,
                message=other,
                signature=operator.sign(other),
                operator_dir=tmp_path / "operator",
            )
    finally:
        store.close()


def test_pasted_signature_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sys.stdin",
        _Lines("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"),
    )
    text = read_pasted_signature("pumpgrok-approval v1\n")
    assert text.startswith("-----BEGIN SSH SIGNATURE-----")
    assert text.endswith("\n")
    monkeypatch.setattr("sys.stdin", _Lines(""))
    with pytest.raises(EOFError, match="no signature"):
        read_pasted_signature("pumpgrok-approval v1\n")


def test_pin_must_match_a_reviewed_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    operator = current_test_operator()
    document = authority.pin_document(operator.pin)
    git = tmp_path / ".git"
    blob = _loose(git, "blob", document.encode("utf-8"))
    tree = _path_tree(git, ["src", "pumpgrok", "config", "operator_authority.json"], blob)
    commit = _loose(git, "commit", f"tree {tree}\n\nreviewed\n".encode())
    ref = git / "refs" / "heads" / "main"
    ref.parent.mkdir(parents=True, exist_ok=True)
    ref.write_text(commit + "\n", encoding="utf-8")
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    pin = tmp_path / "operator_authority.json"
    pin.write_text(document, encoding="utf-8")
    monkeypatch.setattr(authority, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(authority, "DEFAULT_PIN_PATH", pin)
    monkeypatch.setattr(authority, "PIN_PATH", pin)
    loaded = load_pin()
    assert loaded is not None
    assert loaded.fingerprint == operator.pin.fingerprint
    pin.write_text(document.replace(operator.pin.fingerprint, "SHA256:different"), encoding="utf-8")
    with pytest.raises(OperatorAuthorityError, match="does not match HEAD"):
        load_pin()
    missing = tmp_path / "absent.json"
    monkeypatch.setattr(authority, "PIN_PATH", missing)
    monkeypatch.setattr(authority, "DEFAULT_PIN_PATH", missing)
    assert load_pin() is None


def test_legacy_key_paths_lists_operator_key_only(tmp_path: Path) -> None:
    var = tmp_path / "var" / "operator"
    var.mkdir(parents=True)
    key = var / "operator.key"
    key.write_text("not-a-secret\n", encoding="utf-8")
    (var / "other.txt").write_text("x", encoding="utf-8")
    found = legacy_key_paths(tmp_path)
    assert found == [key]
    assert legacy_key_paths(tmp_path / "missing") == []


class _Empty:
    def by_key(self, _key: str) -> None:
        return None

    def read(self, **_kwargs: object) -> list[object]:
        return []


class _Lines:
    def __init__(self, text: str) -> None:
        self._text = text

    def readline(self) -> str:
        if self._text == "":
            return ""
        line, _, rest = self._text.partition("\n")
        self._text = rest
        return line + "\n"


def _loose(git: Path, kind: str, body: bytes) -> str:
    raw = f"{kind} {len(body)}\0".encode() + body
    digest = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
    path = git / "objects" / digest[:2] / digest[2:]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zlib.compress(raw))
    return digest


def _path_tree(git: Path, parts: list[str], blob: str) -> str:
    sha = blob
    mode = "100644"
    for name in reversed(parts):
        body = f"{mode} {name}\0".encode() + bytes.fromhex(sha)
        sha = _loose(git, "tree", body)
        mode = "40000"
    return sha


def test_pin_document_shape_is_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pin = tmp_path / "pin.json"
    monkeypatch.setattr(authority, "PIN_PATH", pin)
    pin.write_text("{", encoding="utf-8")
    with pytest.raises(OperatorAuthorityError, match="unreadable"):
        load_pin()
    pin.write_text("[]\n", encoding="utf-8")
    with pytest.raises(OperatorAuthorityError, match="not an object"):
        load_pin()
    operator = current_test_operator()
    body = json.loads(authority.pin_document(operator.pin))
    body["namespace"] = "other"
    pin.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(OperatorAuthorityError, match="namespace"):
        load_pin()
    body["namespace"] = authority.NAMESPACE
    body["scheme"] = "rsa"
    pin.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(OperatorAuthorityError, match="scheme"):
        load_pin()
    body["scheme"] = "ssh-ed25519"
    body["fingerprint"] = "SHA256:not-the-key"
    pin.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(OperatorAuthorityError, match="fingerprint"):
        load_pin()


def test_choice_refusals(tmp_path: Path) -> None:
    operator = current_test_operator()
    store = LedgerStore(tmp_path / "ledger.sqlite")
    directory = tmp_path / "operator"
    try:
        with pytest.raises(ValueError, match="decision"):
            oc.record_tool_choice(
                store,
                seat="bot-01-scout",
                tool="desk.doctor",
                decision="maybe",
                now=NOW,
                message="x",
                signature="y",
                operator_dir=directory,
            )
        with pytest.raises(oc.OperatorChoiceError, match="unknown seat"):
            message = operator.message(
                "seat_grant", {"seat": "nope", "tool": "desk.doctor", "decision": "allow"}
            )
            oc.record_tool_choice(
                store,
                seat="nope",
                tool="desk.doctor",
                decision="allow",
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=directory,
            )
        with pytest.raises(oc.OperatorChoiceError, match="not in the roster"):
            message = operator.message(
                "seat_grant",
                {"seat": "bot-01-scout", "tool": "not.a.tool", "decision": "allow"},
            )
            oc.record_tool_choice(
                store,
                seat="bot-01-scout",
                tool="not.a.tool",
                decision="allow",
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=directory,
            )
        with pytest.raises(oc.OperatorChoiceError, match="does not name"):
            message = operator.message(
                "seat_grant",
                {"seat": "bot-01-scout", "tool": "desk.brief", "decision": "allow"},
            )
            oc.record_tool_choice(
                store,
                seat="bot-01-scout",
                tool="desk.doctor",
                decision="allow",
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=directory,
            )
        with pytest.raises(oc.OperatorChoiceError, match="not an rpc"):
            message = operator.message("autonomy", {"policy": "manual-ticket"})
            oc.record_rpc_choice(
                store,
                url="https://rpc.example",
                configured_urls=["https://rpc.example"],
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=directory,
            )
        with pytest.raises(oc.OperatorChoiceError, match="autonomy"):
            message = operator.message("autonomy", {"policy": "manual-ticket"})
            oc.record_autonomy_choice(
                store,
                policy="autonomous-paper",
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=directory,
            )
        with pytest.raises(oc.OperatorChoiceError, match="malformed"):
            message = operator.message("grant_batch", {"items": "nope"})
            oc.record_grant_batch(
                store,
                now=NOW,
                message=message,
                signature=operator.sign(message),
                operator_dir=directory,
            )
    finally:
        store.close()


def test_migrate_re_signs_a_legacy_allow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    directory = Path("var") / "operator"
    oc.init_key(directory)
    key = (directory / "operator.key").read_bytes()
    payload = {
        "v": 1,
        "kind": "autonomy",
        "policy": "autonomous-paper",
        "decision": "autonomous-paper",
    }
    body = {
        "scope": "autonomy",
        "by": "human:op",
        "ts_utc": "2026-01-01T00:00:00Z",
        "idempotency_key": "legacy-auto",
        "keys_changed": ["operator_choice:autonomy"],
        "digest": oc._digest(payload),
        "payload": payload,
    }
    body["mac"] = oc._mac(key, body)
    (directory / "choices.jsonl").write_text(json.dumps(body) + "\n", encoding="utf-8")
    with pytest.raises(oc.OperatorChoiceError, match="already exists"):
        oc.init_key(directory)
    assert "autonomy:autonomous-paper" in oc.legacy_grant_items(directory)
    code = main(["onboarding", "migrate"])
    captured = capsys.readouterr()
    assert code == EXIT_OK, captured.err
    assert json.loads(captured.out)["migrated"] is True
    assert (directory / "operator.key").is_file()


def test_legacy_reader_rejects_a_bad_record(tmp_path: Path) -> None:
    directory = tmp_path / "operator"
    oc.init_key(directory)
    key = (directory / "operator.key").read_bytes()
    payload = {
        "v": 1,
        "kind": "rpc",
        "decision": "select",
        "endpoint": {"scheme": "https", "host": "rpc.example", "port": 443},
    }
    body = {
        "scope": "rpc",
        "by": "human:op",
        "ts_utc": "2026-01-01T00:00:00Z",
        "idempotency_key": "legacy-rpc",
        "keys_changed": ["operator_choice:rpc"],
        "digest": "not-the-digest",
        "payload": payload,
    }
    body["mac"] = oc._mac(key, dict(body))
    choices = directory / "choices.jsonl"
    choices.write_text(json.dumps(body) + "\n", encoding="utf-8")
    assert oc.legacy_grant_items(directory) == []
    choices.write_text(json.dumps({"mac": "nope"}) + "\n", encoding="utf-8")
    assert oc.legacy_grant_items(directory) == []
    assert oc.legacy_grant_items(tmp_path / "missing") == []
    with pytest.raises(ValueError, match="port"):
        oc.canonical_endpoint("https://rpc.example:99999")


def test_migrate_picks_up_an_unsigned_autonomy_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = LedgerStore(Path("var") / "ledger.sqlite")
    try:
        ensure_paper_genesis(store, load_settings(mode="paper").risk)
        store.append(
            ts_utc="2026-01-01T00:00:00Z",
            source="paper",
            correlation_id="desk",
            idempotency_key="autonomy|autonomous-paper|2026-01-01",
            type="ConfigChanged",
            payload={
                "source": "paper",
                "by": "human:op",
                "keys_changed": ["autonomy_level"],
                "old_hash": "",
                "new_hash": "autonomous-paper",
            },
        )
    finally:
        store.close()
    code = main(["onboarding", "migrate"])
    captured = capsys.readouterr()
    assert code == EXIT_OK, captured.err
    assert "autonomy:autonomous-paper" in json.loads(captured.out)["items"]


def test_byte_parsers_and_pin_reader_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(OperatorAuthorityError, match="truncated"):
        authority._take_u32(b"\x00\x00", 0)
    with pytest.raises(OperatorAuthorityError, match="truncated"):
        authority._take_string(b"\x00\x00\x00\x05xyz", 0)
    wire = base64.b64encode(b"\x00\x00\x00\x04nope").decode("ascii")
    with pytest.raises(OperatorAuthorityError, match="wire format"):
        parse_public_key_line(f"ssh-ed25519 {wire}")
    git = tmp_path / "git"
    assert authority._git_object(git, "ab") is None
    assert authority._git_object(git, "abcd") is None
    broken = git / "objects" / "ab" / "cd"
    broken.parent.mkdir(parents=True)
    broken.write_bytes(b"not-zlib")
    assert authority._git_object(git, "abcd") is None
    assert authority._tree_entry(b"not a tree", "name") is None
    assert authority._head_commit(git) is None
    (git / "HEAD").write_text("abcdef\n", encoding="utf-8")
    assert authority._commit_tree(git, "abcdef") is None
    monkeypatch.setattr(authority, "_REPO_ROOT", tmp_path / "no-repo")
    assert authority._git_head_blob("src/pumpgrok/config/operator_authority.json") is None
    with pytest.raises(OperatorAuthorityError, match="bad message value"):
        canonical_message("ticket", _fields(mint="line\nbreak"))
    duplicate = canonical_message("ticket", _fields()).replace("side=buy\n", "side=buy\nside=buy\n")
    with pytest.raises(OperatorAuthorityError, match="malformed"):
        parse_message(duplicate)
    with pytest.raises(OperatorAuthorityError, match="expires_at"):
        parse_message(canonical_message("ticket", _fields(expires_at="2026-06-01")))
    with pytest.raises(OperatorAuthorityError, match="nonce"):
        parse_message(canonical_message("ticket", _fields(nonce="zz" * 16)))
    with pytest.raises(OperatorAuthorityError, match="approved_by"):
        parse_message(canonical_message("ticket", _fields(approved_by="human:")))
    with pytest.raises(OperatorAuthorityError, match="max_slippage"):
        parse_message(canonical_message("ticket", _fields(max_slippage_bps="nope")))


def test_legacy_stat_and_unsorted_messages_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(oc.OperatorChoiceError, match="missing"):
        oc._private_stat(tmp_path / "absent", directory=False)
    with pytest.raises(oc.OperatorChoiceError, match="not a regular"):
        oc._private_stat(tmp_path, directory=False)
    loose = tmp_path / "loose.key"
    loose.write_bytes(b"k" * 32)
    os.chmod(loose, 0o644)
    with pytest.raises(oc.OperatorChoiceError, match="0600"):
        oc._private_stat(loose, directory=False)
    with pytest.raises(oc.OperatorChoiceError, match="not a directory"):
        oc._private_stat(loose, directory=True)
    opened = tmp_path / "opened"
    opened.mkdir()
    os.chmod(opened, 0o707)  # nosec B103
    with pytest.raises(oc.OperatorChoiceError, match="writable"):
        oc._private_stat(opened, directory=True)
    with pytest.raises(OperatorAuthorityError, match="not sorted"):
        parse_message("pumpgrok-approval v1\naction=ticket\nzzz=1\naaa=1\n")
    with pytest.raises(OperatorAuthorityError, match="bad message value"):
        parse_message("pumpgrok-approval v1\naction=ticket\nmint=a=b\n")
    monkeypatch.setattr(verbs_ops, "load_pin", lambda: None)
    assert (
        verbs_ops._accept_go_live(
            load_settings(mode="paper"), Decimal("0.1"), datetime(2099, 1, 1, tzinfo=UTC)
        )
        == EXIT_CONFIG
    )


def test_choices_file_failures_are_closed(tmp_path: Path) -> None:
    operator = current_test_operator()
    directory = tmp_path / "operator"
    oc.init_key(directory)
    key = (directory / "operator.key").read_bytes()
    payload = {"v": 1, "kind": "tool", "seat": "s", "tool": "t", "decision": "allow"}
    body: dict[str, object] = {
        "scope": "s|t",
        "by": "human:op",
        "ts_utc": "2026-01-01T00:00:00Z",
        "idempotency_key": "legacy-bad",
        "keys_changed": ["operator_choice:s|t"],
        "digest": oc._digest(payload),
        "payload": payload,
    }
    body["mac"] = "ab" * 32
    choices = directory / "choices.jsonl"
    choices.write_text(json.dumps(body) + "\n", encoding="utf-8")
    with pytest.raises(oc.OperatorChoiceError, match="authentication"):
        oc._read_protected(key, choices)
    message = operator.message(
        "seat_grant",
        {"seat": "bot-01-scout", "tool": "desk.doctor", "decision": "allow"},
    )
    store = LedgerStore(tmp_path / "ledger.sqlite")
    try:
        oc.record_tool_choice(
            store,
            seat="bot-01-scout",
            tool="desk.doctor",
            decision="allow",
            now=NOW,
            message=message,
            signature=operator.sign(message),
            operator_dir=directory,
        )
        recorded = json.loads(choices.read_text(encoding="utf-8").splitlines()[-1])
        recorded["payload"]["decision"] = "deny"
        choices.write_text(json.dumps(recorded) + "\n", encoding="utf-8")
        with pytest.raises(oc.OperatorChoiceError, match="authentication failed"):
            oc.read_authority(directory, store.path, now=NOW)
        choices.write_text("{not-json\n", encoding="utf-8")
        with pytest.raises(oc.OperatorChoiceError, match="corrupt"):
            oc.read_authority(directory, store.path, now=NOW)
    finally:
        store.close()


def test_onboarding_seat_and_tool_state_labels() -> None:
    with pytest.raises(UsageError, match="unknown seat"):
        onboarding_cli._check_seat("nope")
    assert onboarding_cli._tool_state(None, "unavailable") == "unavailable"
    assert onboarding_cli._tool_state(None, "ok") == "not_granted"
    unbound = oc.Decision("s", "allow", "human:op", "d", "k", {}, False)
    denied = oc.Decision("s", "deny", "human:op", "d", "k", {}, True)
    granted = oc.Decision("s", "allow", "human:op", "d", "k", {}, True)
    assert onboarding_cli._tool_state(unbound, "ok") == "unbound"
    assert onboarding_cli._tool_state(denied, "ok") == "denied"
    assert onboarding_cli._tool_state(granted, "ok") == "granted"
    with pytest.raises(OperatorAuthorityError, match="timezone"):
        authority.format_ts(datetime(2026, 1, 1))
    with pytest.raises(OperatorAuthorityError, match="bad message value"):
        canonical_message("ticket", _fields(mint=1))  # type: ignore[arg-type]


def test_unsigned_autonomy_scan_ignores_non_human_rows(tmp_path: Path) -> None:
    store = LedgerStore(tmp_path / "ledger.sqlite")
    try:
        store.append(
            ts_utc="2026-01-01T00:00:00Z",
            source="paper",
            correlation_id="desk",
            idempotency_key="not-autonomy",
            type="ConfigChanged",
            payload={
                "source": "paper",
                "by": "bot-04-sniper",
                "keys_changed": ["other"],
                "old_hash": "",
                "new_hash": "autonomous-paper",
            },
        )
        store.append(
            ts_utc="2026-01-01T00:00:01Z",
            source="paper",
            correlation_id="desk",
            idempotency_key="human-autonomy",
            type="ConfigChanged",
            payload={
                "source": "paper",
                "by": "human:op",
                "keys_changed": ["autonomy_level"],
                "old_hash": "",
                "new_hash": "autonomous-paper",
            },
        )
        assert onboarding_cli._unsigned_autonomy(store) == "autonomous-paper"
    finally:
        store.close()


def test_short_public_key_and_reused_nonce_are_refused(tmp_path: Path) -> None:
    short = authority._put_string(b"ssh-ed25519") + authority._put_string(b"\x11" * 31)
    with pytest.raises(OperatorAuthorityError, match="wire format"):
        parse_public_key_line("ssh-ed25519 " + base64.b64encode(short).decode("ascii"))
    nested = tmp_path / "var" / "desk"
    nested.mkdir(parents=True)
    (nested / "operator.key").write_text("x", encoding="utf-8")
    assert any(path.name == "operator.key" for path in legacy_key_paths(tmp_path))
    operator = current_test_operator()
    message = operator.message("halt_clear", {"reason": "all clear"})
    nonce = authority.parse_message(message)[1]["nonce"]
    store = LedgerStore(tmp_path / "ledger.sqlite")
    try:
        store.append(
            ts_utc="2026-06-01T00:00:00Z",
            source="manual",
            correlation_id="desk",
            idempotency_key=f"operator-sig|{nonce}",
            type="ConfigChanged",
            payload={
                "source": "manual",
                "by": operator.label,
                "keys_changed": ["operator_choice:halt"],
                "old_hash": "",
                "new_hash": "x",
            },
        )
        with pytest.raises(OperatorAuthorityError, match="already been used"):
            assert_nonce_fresh(store, nonce)
    finally:
        store.close()


def test_directory_mode_is_part_of_the_legacy_anchor(tmp_path: Path) -> None:
    directory = tmp_path / "operator"
    directory.mkdir(mode=0o777)
    key = directory / "operator.key"
    key.write_bytes(b"k" * 32)
    os.chmod(key, stat.S_IRUSR | stat.S_IWUSR)
    assert oc.legacy_grant_items(directory) == []


def test_doctor_fails_closed_without_a_usable_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    def _broken() -> None:
        raise OperatorAuthorityError("pin is unreadable")

    monkeypatch.setattr("pumpgrok.doctor.load_pin", _broken)
    failed, lines = authority_lines()
    assert failed is True
    assert any("unreadable" in line for line in lines)
    monkeypatch.setattr("pumpgrok.doctor.load_pin", lambda: None)
    failed, lines = authority_lines()
    assert failed is True
    assert any("unpinned" in line for line in lines)


def test_unsigned_and_mismatched_approvals_are_refused(tmp_path: Path) -> None:
    operator = current_test_operator()
    store = LedgerStore(tmp_path / "ledger.sqlite")
    try:
        bare = ApprovalRecord(
            id="apr-01ARZ3NDEKTSV4RRFFQ69G5FAV",
            kind="halt_clear",
            approved_by=operator.label,
            raw_message="approve",
            at=NOW,
        )
        with pytest.raises(OperatorAuthorityError, match="no signature"):
            require_signed_approval(bare, action="ticket", now=NOW, store=store)
        message = operator.message(
            "halt_clear",
            {"reason": "all clear"},
        )
        signed = bare.model_copy(
            update={
                "signed_message": message,
                "signature": operator.sign(message),
                "raw_message": "all clear",
            }
        )
        with pytest.raises(OperatorAuthorityError, match="does not match"):
            require_signed_approval(signed, action="halt_clear", now=NOW, store=store)
        grants = oc.OperatorGrants(operator_dir=tmp_path / "missing", ledger_path=store.path)
        assert grants.allows("not-a-seat", "desk.doctor") is False
        assert grants.allows("bot-01-scout", "not.a.tool") is False
        ticket = operator.message(
            "ticket",
            {
                "ticket_id": "SOL-20260601-001",
                "side": "buy",
                "mint": "Mint1111111111111111111111111111111111111",
                "size_lamports": "100",
                "max_slippage_bps": "50",
            },
        )
        payload = {
            "kind": "human_buy",
            "approved_by": operator.label,
            "ticket_id": "SOL-20260601-001",
            "mint": "Mint1111111111111111111111111111111111111",
            "size_lamports": 100,
            "max_slippage_bps": 50,
            "signed_message": ticket,
            "signature": operator.sign(ticket),
            "nonce": authority.parse_message(ticket)[1]["nonce"],
            "expires_at": FAR,
            "id": "apr-ticket",
        }
        assert signed_payload_trusted(payload, now=NOW, store=store) is True
        tampered = dict(payload)
        tampered["size_lamports"] = 101
        assert signed_payload_trusted(tampered, now=NOW, store=store) is False
        assert signed_payload_trusted({"kind": "human_buy"}, now=NOW, store=store) is False
        verified = verify_message(ticket, operator.sign(ticket), now=NOW)
        assert _payload_matches_action("live_gate", {"size_lamports": "0"}, verified) is False
        assert _payload_matches_action("note", {}, verified) is False
        halt = operator.message("halt_clear", {"reason": "all clear"})
        halt_verified = verify_message(halt, operator.sign(halt), now=NOW)
        assert (
            _payload_matches_action("halt_clear", {"raw_message": "all clear"}, halt_verified)
            is True
        )
        assert (
            _payload_matches_action("killswitch_clear", {"raw_message": "nope"}, halt_verified)
            is False
        )
        autonomous = ApprovalRecord(
            id="apr-01ARZ3NDEKTSV4RRFFQ69G5FAW",
            kind="autonomous_paper",
            approved_by="risk_engine",
            raw_message="autonomous",
            at=NOW,
        )
        with pytest.raises(OperatorAuthorityError, match="not an operator signature"):
            require_signed_approval(autonomous, action="ticket", now=NOW, store=store)
        with pytest.raises(OperatorAuthorityError, match="does not match the approval"):
            require_signed_approval(signed, action="ticket", now=NOW, store=store)
    finally:
        store.close()
