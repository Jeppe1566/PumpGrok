"""`pumpgrok onboarding`: signed seat-tool access, RPC choice, and public-key pin.

Writes need a signature from the operator's OpenSSH key over a canonical message.
The pin file holds only the public key. ``init-key`` registers that public key;
it does not create a private key on this machine. ``migrate`` prints legacy
grants as one batch to re-sign and leaves ``operator.key`` untouched.

Reads (``list`` and ``rpc`` without ``--endpoint``) need only the pin to be sound.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from typing import Any

from pumpgrok.cli.codes import EXIT_CONFIG, EXIT_OK
from pumpgrok.cli.errors import UsageError, _say
from pumpgrok.cli.operator_io import accept_signature
from pumpgrok.cli.validators import _utc_now
from pumpgrok.config.settings import Settings
from pumpgrok.core import operator_authority
from pumpgrok.core.manifests import EXPECTED_SEAT_IDS, effective_roster, roster_tool_names
from pumpgrok.core.operator_authority import (
    KEYGEN_COMMAND,
    OperatorAuthorityError,
    canonical_message,
    new_nonce,
    parse_public_key_line,
    verify_message,
    write_pin,
)
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.autonomy import AUTONOMY_LEVELS
from pumpgrok.ledger.paths import PAPER_LEDGER_PATH
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.tools import ensure_paper_genesis


def _expires() -> str:
    moment = _utc_now().replace(microsecond=0) + timedelta(days=30)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign(action: str, fields: dict[str, str]) -> tuple[str, str, str]:
    """Print the message, read the armor, and return message, signature, and the label."""
    label = oc.writer_identity(oc.OPERATOR_DIR)
    body = {**fields, "nonce": new_nonce(), "expires_at": _expires(), "approved_by": label}
    message = canonical_message(action, body)
    try:
        signature = accept_signature(message)
        verify_message(message, signature, now=_utc_now())
    except EOFError as exc:
        raise oc.OperatorChoiceError(f"refused: {exc}") from exc
    except OperatorAuthorityError as exc:
        raise oc.OperatorChoiceError(str(exc)) from exc
    return message, signature, label


def _check_seat(seat: str) -> None:
    if seat not in EXPECTED_SEAT_IDS:
        raise UsageError(f"unknown seat {seat!r}; want one of {', '.join(EXPECTED_SEAT_IDS)}")


def _tool_state(decision: oc.Decision | None, authority: str) -> str:
    if authority != "ok":
        return "unavailable"
    if decision is None:
        return "not_granted"
    if not decision.bound:
        return "unbound"
    return "granted" if decision.decision == "allow" else "denied"


def _list(_args: argparse.Namespace, _settings: Settings) -> int:
    authority = "ok"
    reason = ""
    decisions: dict[str, oc.Decision] = {}
    try:
        decisions = oc.read_authority(oc.OPERATOR_DIR, PAPER_LEDGER_PATH)
    except oc.OperatorChoiceError as exc:
        authority = "unavailable"
        reason = str(exc)
    seats: dict[str, list[dict[str, Any]]] = {}
    for seat in EXPECTED_SEAT_IDS:
        rows = []
        for entry in effective_roster(oc.DEFAULT_CONTRACTS_DIR, seat):
            name = str(entry["name"])
            decision = decisions.get(oc.tool_scope(seat, name))
            rows.append(
                {
                    "tool": name,
                    "side_effect": str(entry["side_effect"]),
                    "state": _tool_state(decision, authority),
                }
            )
        seats[seat] = rows
    rpc: dict[str, Any] = {"status": "unavailable"}
    if authority == "ok":
        status, endpoint = oc.rpc_status(oc.OPERATOR_DIR, PAPER_LEDGER_PATH)
        rpc = {"status": status}
        if endpoint is not None:
            rpc["endpoint"] = endpoint.as_dict()
    payload: dict[str, Any] = {"authority": authority, "seats": seats, "rpc": rpc}
    if reason:
        payload["reason"] = reason
    _say(sys.stdout, json.dumps(payload, indent=2, sort_keys=True))
    return EXIT_OK


def _init_key(_args: argparse.Namespace, _settings: Settings) -> int:
    """Register the operator public key. The private key is created on the operator's PC."""
    _say(sys.stderr, "On the operator machine, create an Ed25519 key and set a passphrase:")
    _say(sys.stderr, KEYGEN_COMMAND)
    _say(sys.stderr, "When ssh-keygen asks, enter a passphrase. Do not pass an empty -N.")
    _say(sys.stderr, "Paste the single line from ~/.ssh/pumpgrok_operator.pub:")
    line = sys.stdin.readline()
    if not line.strip():
        raise oc.OperatorChoiceError("refused: no public key was pasted")
    try:
        key = parse_public_key_line(line)
    except OperatorAuthorityError as exc:
        raise oc.OperatorChoiceError(str(exc)) from exc
    write_pin(operator_authority.PIN_PATH, key)
    _say(
        sys.stdout,
        json.dumps(
            {
                "pinned": str(operator_authority.PIN_PATH),
                "fingerprint": key.fingerprint,
                "note": "Commit this file. It grants nothing until that commit is HEAD.",
            }
        ),
    )
    return EXIT_OK


def _record_tool(
    args: argparse.Namespace, settings: Settings, decision: str, phrase_verb: str
) -> int:
    del phrase_verb
    _check_seat(args.seat)
    if args.tool not in roster_tool_names(oc.DEFAULT_CONTRACTS_DIR, args.seat):
        raise UsageError(f"{args.tool} is not in the roster of {args.seat}")
    message, signature, label = _sign(
        "seat_grant",
        {"seat": args.seat, "tool": args.tool, "decision": decision},
    )
    store = LedgerStore(PAPER_LEDGER_PATH)
    try:
        ensure_paper_genesis(store, settings.risk)
        oc.record_tool_choice(
            store,
            seat=args.seat,
            tool=args.tool,
            decision=decision,
            now=_utc_now(),
            message=message,
            signature=signature,
        )
    finally:
        store.close()
    _say(
        sys.stdout,
        json.dumps({"seat": args.seat, "tool": args.tool, "decision": decision, "by": label}),
    )
    return EXIT_OK


def _access(args: argparse.Namespace, settings: Settings) -> int:
    return _record_tool(args, settings, args.decision, args.decision)


def _revoke(args: argparse.Namespace, settings: Settings) -> int:
    return _record_tool(args, settings, "revoke", "revoke")


def _rpc(args: argparse.Namespace, settings: Settings) -> int:
    if args.endpoint is None:
        status, endpoint = oc.rpc_status(oc.OPERATOR_DIR, PAPER_LEDGER_PATH)
        payload: dict[str, Any] = {"status": status}
        if endpoint is not None:
            payload["endpoint"] = endpoint.as_dict()
        _say(sys.stdout, json.dumps(payload))
        return EXIT_OK
    try:
        chosen = oc.endpoint_choice(args.endpoint, settings.rpc.endpoints)
    except ValueError as exc:
        raise UsageError(f"bad --endpoint: {exc}") from exc
    message, signature, label = _sign(
        "rpc",
        {"scheme": chosen.scheme, "host": chosen.host, "port": str(chosen.port)},
    )
    store = LedgerStore(PAPER_LEDGER_PATH)
    try:
        oc.record_rpc_choice(
            store,
            url=args.endpoint,
            configured_urls=settings.rpc.endpoints,
            now=_utc_now(),
            message=message,
            signature=signature,
        )
    finally:
        store.close()
    _say(
        sys.stdout,
        json.dumps({"status": "explicit", "endpoint": chosen.as_dict(), "by": label}),
    )
    return EXIT_OK


def _unsigned_autonomy(store: LedgerStore) -> str | None:
    level: str | None = None
    for event in store.read(types=["ConfigChanged"], limit=None):
        payload = event.get("payload")
        if not isinstance(payload, dict):
            continue
        keys = payload.get("keys_changed")
        policy = payload.get("new_hash")
        by = str(payload.get("by") or "")
        if not isinstance(keys, list) or "autonomy_level" not in keys:
            continue
        if policy in AUTONOMY_LEVELS and by.startswith("human:"):
            level = str(policy)
    return level


def _migrate(_args: argparse.Namespace, settings: Settings) -> int:
    """Print legacy grants as one batch, then import the operator's signature.

    Does not delete or rewrite ``var/operator/operator.key``.
    """
    items = list(oc.legacy_grant_items(oc.OPERATOR_DIR))
    if PAPER_LEDGER_PATH.exists():
        store = LedgerStore(PAPER_LEDGER_PATH)
        try:
            policy = _unsigned_autonomy(store)
        finally:
            store.close()
        if policy is not None and f"autonomy:{policy}" not in items:
            items.append(f"autonomy:{policy}")
    items = sorted(set(items))
    if not items:
        _say(sys.stdout, json.dumps({"migrated": False, "items": []}))
        return EXIT_OK
    message, signature, label = _sign("grant_batch", {"items": ",".join(items)})
    store = LedgerStore(PAPER_LEDGER_PATH)
    try:
        ensure_paper_genesis(store, settings.risk)
        oc.record_grant_batch(store, now=_utc_now(), message=message, signature=signature)
    finally:
        store.close()
    _say(sys.stdout, json.dumps({"migrated": True, "items": items, "by": label}))
    return EXIT_OK


_HANDLERS = {
    "init-key": _init_key,
    "pin-key": _init_key,
    "list": _list,
    "access": _access,
    "revoke": _revoke,
    "rpc": _rpc,
    "migrate": _migrate,
}


def onboarding_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Run one onboarding subcommand. Authority refusals exit 1 and write nothing."""
    try:
        return _HANDLERS[args.cmd](args, settings)
    except oc.OperatorChoiceError as exc:
        _say(sys.stderr, str(exc))
        return EXIT_CONFIG
