"""Read and human-gated verbs: doctor, live, replay, report, verify."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from pumpgrok.cli.codes import EXIT_CONFIG, EXIT_OK
from pumpgrok.cli.errors import UsageError, _not_implemented, _say
from pumpgrok.cli.operator_io import accept_signature
from pumpgrok.cli.validators import (
    _human_by,
    _jsonable,
    _ledger_id_or_none,
    _report_date,
    _utc_now,
)
from pumpgrok.cli.verbs_state import operator_active_set
from pumpgrok.cli.wiring import _repo_root
from pumpgrok.config.sections.v4 import resolve_wake_mode
from pumpgrok.config.settings import ConfigError, Settings
from pumpgrok.core.errors import DataStale, ReplayMissingRecord
from pumpgrok.core.idempotency import canonical_json
from pumpgrok.core.operator_authority import (
    OperatorAuthorityError,
    canonical_message,
    load_pin,
    new_nonce,
    parse_message,
    verify_message,
)
from pumpgrok.core.units import sol_to_lamports
from pumpgrok.datafeed import transport as datafeed_transport
from pumpgrok.doctor import (
    authority_lines,
    doctor_report,
    event_mode_problems,
    failing_inputs,
    input_inventory,
    installed_job_findings,
    inventory_json,
)
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.paths import PAPER_LEDGER_PATH
from pumpgrok.ledger.store import LedgerStore
from pumpgrok.replay.clock import WallClock
from pumpgrok.reporting.daily import DailyReport
from pumpgrok.reporting.render import render_daily, render_weekly
from pumpgrok.reporting.weekly import WeeklyReport
from pumpgrok.supervisor.scheduler import run_once_replay
from pumpgrok.tools import ensure_paper_genesis

log = logging.getLogger("pumpgrok.cli")


def _doctor_verb(args: argparse.Namespace, settings: Settings) -> int:
    wake_mode = resolve_wake_mode(getattr(args, "wake_mode", None), settings.events.wake_mode)
    if wake_mode == "event":
        problems = event_mode_problems(installed_job_findings())
        if problems:
            raise ConfigError(problems)
    if not args.json:
        lines = doctor_report(settings, wake_mode=wake_mode)
        _say(sys.stdout, *lines)
        return EXIT_CONFIG if any(line.startswith("fail  authority") for line in lines) else EXIT_OK
    records = input_inventory(settings, settings.effective_mode)
    _say(sys.stdout, inventory_json(records))
    failed, _lines = authority_lines()
    return EXIT_CONFIG if failing_inputs(records) or failed else EXIT_OK


def _live_serve(args: argparse.Namespace, settings: Settings) -> int:
    """Serve the live-data paper root. --mode live never reaches this handler."""
    # Deferred so importing the CLI does not load the event bus.
    from pumpgrok.datafeed import feed_loop  # noqa: PLC0415

    endpoint = args.rpc
    if not isinstance(endpoint, str) or datafeed_transport.endpoint_carries_credential(endpoint):
        raise UsageError("live serve --rpc must not carry a credential")
    api_key = datafeed_transport.rpc_key_for_endpoint(
        endpoint, settings.rpc.endpoints, settings.rpc.api_key
    )
    try:
        transport = datafeed_transport.make_read_transport(endpoint, api_key=api_key)
    except ValueError:
        raise UsageError("live serve --rpc endpoint is invalid") from None
    try:
        return feed_loop.serve_once(
            endpoint=endpoint,
            transport=transport,
            clock=WallClock(),
            data_dir=Path("var") / "live-serve",
            budget=settings.risk,
            limits=settings.limits,
            once=bool(args.once),
            rng_seed=settings.replay.seed,
            portal_ws_url=settings.data.ws_url,
            exits=settings.exits,
            rpc_api_key=api_key,
            record_feed=not bool(getattr(args, "no_record_feed", False)),
        )
    except UsageError:
        raise
    except Exception:
        # Connection failures, provider errors and tracebacks must not carry
        # the RPC key, the endpoint URL, or the original exception text.
        raise UsageError("live serve failed") from None


def _live_verb(args: argparse.Namespace, settings: Settings) -> int:
    if args.cmd == "confirm":
        return _live_confirm(args, settings)
    if args.cmd == "serve":
        return _live_serve(args, settings)
    return _not_implemented(f"live {args.cmd}")


def _live_confirm(args: argparse.Namespace, settings: Settings) -> int:
    """Write the HMAC-signed human confirmation record (paper-engine.md 7.3).

    Binds the record to the config hash with the operator-held
    ``PUMPGROK_CONFIRMATION_KEY`` that no seat or tool can read, and appends
    ``ApprovalRecorded(kind=live_gate)`` to the ledger. Never changes the
    effective mode.
    """
    _human_by(args.by, "live confirm")
    try:
        cap_sol = Decimal(str(args.notional_cap))
    except InvalidOperation as exc:
        raise UsageError(f"bad --notional-cap {args.notional_cap!r}: want decimal SOL") from exc
    if not (Decimal("0") < cap_sol <= Decimal("1.0")):
        raise UsageError(f"bad --notional-cap {args.notional_cap!r}: want 0 < cap <= 1.0")
    try:
        expires = datetime.fromisoformat(str(args.expires).replace("Z", "+00:00"))
    except ValueError as exc:
        raise UsageError(f"bad --expires {args.expires!r}: want ISO-8601 UTC") from exc
    if expires.tzinfo is None:
        raise UsageError(f"bad --expires {args.expires!r}: want an offset or Z, not a naive time")
    try:
        expires_utc = expires.astimezone(UTC)
    except (OverflowError, ValueError) as exc:
        raise UsageError(f"bad --expires {args.expires!r}: expiry is out of range") from exc
    if expires_utc <= _utc_now():
        raise UsageError(f"bad --expires {args.expires!r}: expiry is in the past")
    signed = _accept_go_live(settings, cap_sol, expires_utc)
    if isinstance(signed, int):
        return signed
    signer, message, signature, config_hash, cap_lamports = signed
    confirmed_at = _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_text = expires_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "ledger_id": _ledger_id_or_none(),
        "config_hash": config_hash,
        "confirmed_by": signer,
        "confirmed_at": confirmed_at,
        "expires_at": expires_text,
        "notional_cap_lamports": cap_lamports,
        "wallet_allowlist_sha256": hashlib.sha256(b"[]").hexdigest(),
        "statement": (
            "I confirm live trading with the listed wallet and cap. "
            "I have read SECURITY.md and RISK_POLICY.md."
        ),
        "signed_message": message,
    }
    record: dict[str, Any] = dict(body)
    record["signature"] = signature
    target = Path.cwd() / "var" / "live_confirmation.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    _append_live_approval(signer, cap_lamports, signature, settings, message)
    _say(sys.stdout, json.dumps({"confirmation_record": str(target), "config_hash": config_hash}))
    return EXIT_OK


def _accept_go_live(
    settings: Settings, cap_sol: Decimal, expires_utc: datetime
) -> tuple[str, str, str, str, int] | int:
    """Signer, message, signature, config hash and cap, or an exit code."""
    if load_pin() is None:
        _say(sys.stderr, "live confirm refused: no operator public key is pinned")
        return EXIT_CONFIG
    try:
        signer = oc.writer_identity()
    except oc.OperatorChoiceError as exc:
        _say(sys.stderr, str(exc))
        return EXIT_CONFIG
    config_hash = hashlib.sha256(
        canonical_json(_jsonable(settings.model_dump(mode="json"))).encode("utf-8")
    ).hexdigest()
    cap_lamports = sol_to_lamports(cap_sol)
    expires_text = expires_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        message = canonical_message(
            "go_live",
            {
                "config_hash": config_hash,
                "notional_cap_lamports": str(cap_lamports),
                "expires_at": expires_text,
                "nonce": new_nonce(),
                "ledger_id": _ledger_id_or_none(),
                "approved_by": signer,
            },
        )
        signature = accept_signature(message)
        verify_message(message, signature, now=_utc_now())
    except (EOFError, OperatorAuthorityError) as exc:
        _say(sys.stderr, f"live confirm refused: {exc}")
        return EXIT_CONFIG
    return signer, message, signature, config_hash, cap_lamports


def _append_live_approval(
    by: str, cap_lamports: int, signature: str, settings: Settings, message: str = ""
) -> None:
    """Append ApprovalRecorded(kind=live_gate) with the confirmation signature."""
    fields: dict[str, str] = {}
    if message:
        _action, fields = parse_message(message)
    store = LedgerStore(PAPER_LEDGER_PATH)
    try:
        ensure_paper_genesis(store, settings.risk)
        now = _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
        nonce = fields.get("nonce", "")
        store.append(
            ts_utc=now,
            source="manual",
            correlation_id="desk",
            idempotency_key=f"live-confirm-{nonce or signature[:16]}",
            type="ApprovalRecorded",
            payload={
                "source": "manual",
                "id": f"apr-live-{signature[:16]}",
                "kind": "live_gate",
                "approved_by": by,
                "at": now,
                "size_lamports": cap_lamports,
                "token_units": 0,
                "raw_message": "live confirm",
                "signed_message": message,
                "signature": signature,
                "nonce": nonce,
                "expires_at": fields.get("expires_at", ""),
            },
        )
    finally:
        store.close()


def _report_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Emit the daily or weekly ASCII paper report to stdout (PAPER-006).

    Reads the ledger read-only: the path is guarded and sqlite opens it with
    ``mode=ro``, so reporting never creates ``var/`` files.
    """
    ledger_arg = getattr(args, "ledger", None)
    ledger = Path(str(ledger_arg)) if ledger_arg else Path.cwd() / PAPER_LEDGER_PATH
    mode = settings.effective_mode
    if args.daily:
        day = _report_date(args.day, "--day")
        body = render_daily(DailyReport.build(ledger, day, mode=mode))
    else:
        week = _report_date(args.week, "--week")
        body = render_weekly(WeeklyReport.build(ledger, week, mode=mode, root=Path.cwd(), now=week))
    if args.out:
        target = Path(str(args.out))
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(body, encoding="utf-8")
        os.replace(tmp, target)
    _say(sys.stdout, body.rstrip("\n"))
    return EXIT_OK


def _verify_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Replay a fixture dataset into its canonical replay ledger and verify it.

    ``--fixture`` names a directory or a dataset bundled under
    ``tests/fixtures/replay/<name>``. The run recreates
    ``var/replay/<dataset>/ledger.sqlite``, prints the ``events.hash`` of the
    chain, and exits 0 only when the chain verifies CONSISTENT.
    """
    raw = str(args.fixture)
    candidate = Path(raw)
    if candidate.is_dir():
        dataset_dir = candidate
    else:
        bundled = _repo_root() / "tests" / "fixtures" / "replay" / raw
        if not bundled.is_dir():
            raise ConfigError([f"unknown fixture dataset: {raw!r}"])
        dataset_dir = bundled
    try:
        result = run_once_replay(
            dataset_dir,
            settings.filter,
            seed=settings.replay.seed,
            exits=settings.exits,
            budget=settings.risk,
            limits=settings.limits,
            active_set=operator_active_set(settings),
        )
    except (DataStale, ReplayMissingRecord) as exc:
        _say(sys.stderr, f"replay failed: {exc.code}: {exc.message}")
        return EXIT_CONFIG
    _say(sys.stdout, f"events.hash={result.events_hash}")
    _say(sys.stdout, f"verify=CONSISTENT seq={result.seq} events={result.events_read}")
    return EXIT_OK
