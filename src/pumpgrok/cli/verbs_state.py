"""Desk state verbs: run, paper, state, killswitch, ticket."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

from pumpgrok.cli.codes import (
    DATASET_NAME_RE,
    EXIT_CONFIG,
    EXIT_LIVE,
    EXIT_NOT_IMPLEMENTED,
    EXIT_OK,
)
from pumpgrok.cli.errors import (
    UsageError,
    _not_implemented,
    _refuse_forbidden_seat,
    _say,
    _tool_error,
)
from pumpgrok.cli.operator_io import accept_signature
from pumpgrok.cli.paper_trade import run_paper_trade
from pumpgrok.cli.validators import (
    _human_by,
    _mint,
    _mint_approval_id,
    _utc_now,
)
from pumpgrok.cli.wiring import (
    _call_use,
    _repo_root,
    _run_wired,
    _seat_manifest_id,
    _unflattened_lines,
)
from pumpgrok.config.sections.v4 import resolve_wake_mode
from pumpgrok.config.settings import ConfigError, Settings, health_port
from pumpgrok.core.approvals import ApprovalRecord
from pumpgrok.core.ids import IdFactory
from pumpgrok.core.manifests import EXPECTED_SEAT_IDS, roster_tool_names
from pumpgrok.core.operator_authority import (
    OperatorAuthorityError,
    canonical_message,
    new_nonce,
    verify_message,
)
from pumpgrok.core.tool import Tool
from pumpgrok.datafeed import transport as datafeed_transport
from pumpgrok.doctor import (
    event_mode_problems,
    failing_inputs,
    input_inventory,
    installed_job_findings,
)
from pumpgrok.execution.live.live_gate import LiveGate, refusal_lines
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.active_set import read_active_param_set
from pumpgrok.ledger.autonomy import autonomy_rows, read_autonomy
from pumpgrok.ledger.paths import PAPER_LEDGER_PATH
from pumpgrok.ledger.store import LedgerInconsistent, LedgerStore
from pumpgrok.ledger.tickets import (
    TicketAllocationFailed,
    allocate_ticket,
    filled_ticket_key,
    reserve_ticket,
)
from pumpgrok.promotion.demote import demote
from pumpgrok.replay.clock import WallClock, format_ts_utc
from pumpgrok.replay.fixtures import load_dataset
from pumpgrok.replay.live_recorder import DatasetConflict, LiveRecorder
from pumpgrok.replay.normalize import to_curve_tick
from pumpgrok.replay.rng import make_rng
from pumpgrok.replay.runner import format_trade
from pumpgrok.risk.engine import RiskEngine
from pumpgrok.risk.killswitch import ClearRefused, KillSwitch, killswitch_file
from pumpgrok.risk.strategy_kill import clear_strategy_kill, set_strategy_kill
from pumpgrok.supervisor.scheduler import run_once_replay, serve_replay
from pumpgrok.tools import ensure_paper_genesis
from pumpgrok.upgrade.params import ParamSet

log = logging.getLogger("pumpgrok.cli")


def operator_active_set(settings: Settings) -> ParamSet | None:
    """Active param set recorded in the operator ledger, or ``None`` when none was.

    The ledger is opened only when it exists, so a run that never recorded a set
    creates nothing. A recorded set that fails verification raises CorruptState.
    """
    if not PAPER_LEDGER_PATH.exists():
        return None
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        return read_active_param_set(store)
    finally:
        store.close()


def _tool_authenticated(decisions: dict[str, oc.Decision], seat: str, tool: str) -> bool:
    """True only when the latest decision for the tool is a bound allow; a revoke never counts."""
    decision = decisions.get(oc.tool_scope(seat, tool))
    return decision is not None and decision.allowed


def _unauthenticated_seat_lines() -> list[str]:
    """One line per seat whose roster tools lack an authenticated decision (ONB-04)."""
    try:
        decisions = oc.read_authority(oc.OPERATOR_DIR, PAPER_LEDGER_PATH)
    except (oc.OperatorChoiceError, OSError, ValueError, sqlite3.Error):
        decisions = {}
    lines: list[str] = []
    for seat in EXPECTED_SEAT_IDS:
        try:
            tools = sorted(roster_tool_names(oc.DEFAULT_CONTRACTS_DIR, seat))
        except (OSError, ValueError):
            lines.append(f"    - seat {seat}: roster is unreadable")
            continue
        lacking = [tool for tool in tools if not _tool_authenticated(decisions, seat, tool)]
        if lacking:
            lines.append(
                f"    - seat {seat}: {len(lacking)} of {len(tools)} roster tools "
                "lack an authenticated decision"
            )
    return lines


def _paper_start_gate(settings: Settings) -> list[str]:
    """Lines naming each missing paper input, or none when the start may proceed.

    Runs before any supervisor starts. It names inputs, seats and counts, never a value. The
    paper inventory marks the wallet not-read, so this reads no wallet input.
    """
    failing = failing_inputs(input_inventory(settings, "paper"))
    lines = [f"  - {record.name}: {record.status} (required for paper)" for record in failing]
    if any(record.name == "seat_tool_access" for record in failing):
        lines.extend(_unauthenticated_seat_lines())
    return lines


def _parse_mints(raw: str | None) -> frozenset[str] | None:
    """Validate a comma-separated mint list. None means every mint is admitted."""
    if raw is None:
        return None

    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        raise UsageError("bad --mints: want a comma-separated mint list")
    return frozenset(_mint(part) for part in parts)


def _run_record(args: argparse.Namespace, settings: Settings) -> int:
    """Record a live-paper session into var/datasets/<name>/ and print the sealed path."""

    if args.replay:
        raise UsageError("run --record cannot be combined with --replay")
    if args.duration is None or args.duration <= 0:
        raise UsageError("run --record needs a positive --duration")
    name = args.record
    if not isinstance(name, str) or not DATASET_NAME_RE.fullmatch(name):
        raise UsageError(f"dataset name is not a plain name: {name!r}")
    mints = _parse_mints(getattr(args, "mints", None))
    endpoints = settings.rpc.endpoints
    if not endpoints:
        raise UsageError("run --record needs an RPC endpoint")
    endpoint = endpoints[0]
    # Deferred so importing the CLI does not load the event bus.
    from pumpgrok.datafeed import feed_loop  # noqa: PLC0415

    try:
        transport = datafeed_transport.make_read_transport(endpoint)
    except ValueError as exc:
        raise UsageError("run --record endpoint is invalid") from exc
    dataset_dir = Path("var") / "datasets" / name
    try:
        sealed = feed_loop.record_session(
            dataset_dir,
            duration_s=args.duration,
            mints=mints,
            clock=WallClock(),
            transport=transport,
            recorder_factory=feed_loop.recorder_factory,
            endpoint=endpoint,
            budget=settings.risk,
            limits=settings.limits,
            rng_seed=settings.replay.seed,
            portal_ws_url=settings.data.ws_url,
        )
    except DatasetConflict as exc:
        _say(sys.stderr, f"usage error: {exc.message}")
        return EXIT_CONFIG
    except ValueError as exc:
        _say(sys.stderr, f"usage error: {exc}")
        return EXIT_CONFIG
    _say(sys.stdout, json.dumps({"dataset": str(sealed)}))
    return EXIT_OK


def _run_start_block(args: argparse.Namespace, settings: Settings) -> tuple[int | None, str]:
    """Exit code that refuses a non-record run before a supervisor starts, plus wake mode."""
    if settings.effective_mode == "live":
        gate = LiveGate(
            mode=settings.effective_mode,
            environ=os.environ,
            root=Path.cwd(),
            live_enabled=settings.live.enabled,
            wallet_allowlist=settings.wallet.allowlist,
            notional_cap_lamports=settings.live.notional_cap_lamports,
        )
        preconditions = gate.evaluate(now=_utc_now().strftime("%Y-%m-%d"))
        if any(not item.met for item in preconditions):
            _say(sys.stderr, *refusal_lines(preconditions))
            return EXIT_LIVE, settings.events.wake_mode
    refusal = _mode_refusal(args)
    if refusal is not None:
        return refusal, settings.events.wake_mode
    wake_mode = resolve_wake_mode(getattr(args, "wake_mode", None), settings.events.wake_mode)
    if wake_mode == "event":
        problems = event_mode_problems(installed_job_findings())
        if problems:
            _say(
                sys.stderr,
                "event mode refused: no supervisor was started",
                *(f"  - {problem}" for problem in problems),
            )
            return EXIT_CONFIG, wake_mode
    # The `--once --replay` checkpoint is a fixture pass that needs no live
    # paper inputs (ONB-03 gates a live start); every other paper start,
    # including `--serve`, refuses until the inputs are present.
    checkpoint = bool(getattr(args, "once", False)) and getattr(args, "replay", None) is not None
    if settings.effective_mode == "paper" and not checkpoint:
        missing = _paper_start_gate(settings)
        if missing:
            _say(
                sys.stderr,
                "paper start refused: required inputs are missing; no supervisor was started "
                "(see `pumpgrok onboarding list`)",
                *missing,
            )
            return EXIT_CONFIG, wake_mode
    return None, wake_mode


def _record_dataset(args: argparse.Namespace, settings: Settings) -> int:
    """`run --record DATASET`: seal a recorded dataset from the replay source.

    The source is `--replay <dir>` when given, else the bundled smoke
    fixture; the sealed output passes load_dataset unchanged (REC-03).
    """
    source = (
        Path(args.replay)
        if args.replay
        else _repo_root() / "tests" / "fixtures" / "replay" / "smoke"
    )
    dataset = load_dataset(source)
    target = Path(str(args.record))
    recorder = LiveRecorder(target, clock=WallClock())
    for record in dataset.events:
        recorder.record_tick(to_curve_tick(dict(record)))
    recorder.seal_dataset(target.name or dataset.manifest.dataset, seed_hint=settings.replay.seed)
    _say(sys.stdout, f"recorded dataset sealed into {target}")
    return EXIT_OK


def _run(args: argparse.Namespace, settings: Settings) -> int:
    if getattr(args, "record", None) is not None and getattr(args, "duration", None):
        return _run_record(args, settings)
    if getattr(args, "record", None) is not None:
        return _record_dataset(args, settings)
    blocked, wake_mode = _run_start_block(args, settings)
    if blocked is not None:
        return blocked
    if args.serve:
        return _serve_replay_loop(Path(args.replay), settings, wake_mode)
    return _skip_cycle(Path(args.replay), settings, wake_mode)


def _mode_refusal(args: argparse.Namespace) -> int | None:
    """Exit code refusing a `run` argument combination this release does not run, or None."""
    if args.record is None and args.duration is not None:
        return _not_implemented("run --record")
    if args.serve:
        if args.once or not args.replay:
            _say(
                sys.stderr,
                "not implemented: `run --serve` needs `--replay <dir>` without `--once`",
            )
            return EXIT_NOT_IMPLEMENTED
    elif not (args.once and args.replay):
        _say(
            sys.stderr,
            "not implemented: this release runs only `run --mode paper --once --replay <dir>`",
        )
        return EXIT_NOT_IMPLEMENTED
    return None


def _serve_replay_loop(source: Path, settings: Settings, wake_mode: str) -> int:
    """D1 serve path: replay a recorded dataset in a loop, serving /healthz and /metrics."""
    dataset_name = source.resolve().name
    if not DATASET_NAME_RE.fullmatch(dataset_name):
        raise ConfigError([f"replay directory name is not a plain name: {dataset_name!r}"])
    port = health_port(settings)
    if port <= 0:
        _say(sys.stderr, "run --serve needs a nonzero health port: set PUMPGROK_HEALTH__PORT")
        return EXIT_CONFIG
    host = settings.health.host
    log.info("serve starting (dataset=%s host=%s port=%d)", dataset_name, host, port)
    return asyncio.run(
        serve_replay(
            source,
            settings.filter,
            seed=settings.replay.seed,
            host=host,
            port=port,
            exits=settings.exits,
            budget=settings.risk,
            limits=settings.limits,
            active_set=operator_active_set(settings),
            wake_mode=wake_mode,
        )
    )


def _skip_cycle(source: Path, settings: Settings, wake_mode: str) -> int:
    dataset_name = source.resolve().name
    if not DATASET_NAME_RE.fullmatch(dataset_name):
        raise ConfigError([f"replay directory name is not a plain name: {dataset_name!r}"])

    result = run_once_replay(
        source,
        settings.filter,
        seed=settings.replay.seed,
        exits=settings.exits,
        budget=settings.risk,
        limits=settings.limits,
        active_set=operator_active_set(settings),
        wake_mode=wake_mode,
    )
    _say(sys.stdout, f"engine decision={result.decision} reason={result.reason}")
    _say(sys.stdout, *(format_trade(trade) for trade in result.trades))
    filled = sum(1 for trade in result.trades if trade.outcome == "filled")
    _say(sys.stdout, f"trades filled={filled} not_filled={len(result.trades) - filled}")
    return EXIT_OK


def _paper(args: argparse.Namespace, settings: Settings) -> int:
    """Paper buy or sell: one order through quote, simulate and place."""
    return run_paper_trade(args, settings)


def _set_autonomy(policy: str, by: str, settings: Settings) -> int:
    """Record a signed autonomy level. ``--by`` is not the authority label."""
    del by
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        previous = read_autonomy(store)
        try:
            signer = oc.writer_identity()
            message = canonical_message(
                "autonomy",
                {
                    "policy": policy,
                    "nonce": new_nonce(),
                    "expires_at": (_utc_now().replace(microsecond=0) + timedelta(days=30)).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "approved_by": signer,
                },
            )
            signature = accept_signature(message)
            oc.record_autonomy_choice(
                store,
                policy=policy,
                now=_utc_now(),
                message=message,
                signature=signature,
            )
        except (EOFError, OperatorAuthorityError, oc.OperatorChoiceError) as exc:
            _say(sys.stderr, str(exc))
            return EXIT_CONFIG
        ts_utc = format_ts_utc(WallClock().now())
        store.append_batch(
            autonomy_rows(
                policy,
                signer,
                previous=previous,
                ts_utc=ts_utc,
                source="paper",
                correlation_id="desk",
            )
        )
    finally:
        store.close()
    _say(
        sys.stdout,
        json.dumps({"ok": True, "autonomy": policy, "previous": previous, "by": signer}),
    )
    return EXIT_OK


def _signed_clear(action: str, by: str, reason: str) -> ApprovalRecord:
    """Build a clear approval and require the operator's signature over ``reason``."""
    signer = oc.writer_identity()
    message = canonical_message(
        action,
        {
            "reason": reason,
            "nonce": new_nonce(),
            "expires_at": (_utc_now().replace(microsecond=0) + timedelta(days=1)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "approved_by": signer,
        },
    )
    try:
        signature = accept_signature(message)
    except EOFError as exc:
        raise oc.OperatorChoiceError(f"refused: {exc}") from exc
    try:
        verified = verify_message(message, signature, now=_utc_now())
    except OperatorAuthorityError as exc:
        raise oc.OperatorChoiceError(str(exc)) from exc
    return ApprovalRecord(
        id=_mint_approval_id(),
        kind="halt_clear" if action == "halt_clear" else "killswitch_clear",
        approved_by=signer,
        raw_message=reason,
        at=_utc_now(),
        signed_message=message,
        signature=signature,
        nonce=verified.nonce,
        expires_at=verified.fields["expires_at"],
    )


def _halt_clear(by: str, reason: str, settings: Settings) -> int:
    """Append ``HaltCleared`` plus the consumed ``halt_clear`` approval (R5)."""
    del by
    verb = "state halt --clear"
    try:
        approval = _signed_clear("halt_clear", "", reason)
    except oc.OperatorChoiceError as exc:
        _say(sys.stderr, str(exc))
        return EXIT_CONFIG
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        clock = WallClock()
        engine = RiskEngine(
            store=store,
            budget=settings.risk,
            ids=IdFactory(clock, make_rng(settings.replay.seed)),
            clock=clock,
            limits=settings.limits,
        )
        try:
            engine.request_halt_clear(approval, reason, source="paper", correlation_id="desk")
        except (ValueError, sqlite3.IntegrityError, LedgerInconsistent) as exc:
            return _tool_error(verb, "halt_clear_refused", str(exc))
    finally:
        store.close()
    _say(
        sys.stdout,
        json.dumps({"ok": True, "halt": "cleared", "by": approval.approved_by, "reason": reason}),
    )
    return EXIT_OK


def _resume(target: str, by: str, settings: Settings) -> int:
    """Record a seat resume from observe-only (paper-engine.md 6.4, R22)."""
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        ts_utc = format_ts_utc(WallClock().now())
        store.append(
            ts_utc=ts_utc,
            source="paper",
            correlation_id="desk",
            idempotency_key=f"resume|{target}|{ts_utc}",
            type="JournalNote",
            payload={
                "source": "paper",
                "seat": target,
                "note_kind": "note",
                "text": f"resume {target} by {by}",
                "refs": [],
            },
        )
    finally:
        store.close()
    _say(sys.stdout, json.dumps({"ok": True, "seat": target, "by": by}))
    return EXIT_OK


def _state(args: argparse.Namespace, settings: Settings) -> int:
    verb = f"state {args.cmd}"
    if args.cmd == "resume":
        # Human-only (R22): the supervisor folds the note in 04-08. The
        # target seat resolves through the roster; sniper/exit targets are
        # allowed here because resuming them is the point.
        by = _human_by(args.by, verb)
        try:
            target = _seat_manifest_id(args.seat)
        except UsageError as exc:
            _say(sys.stderr, f"usage error: {exc}")
            return EXIT_CONFIG
        return _resume(target, by, settings)
    refused = _refuse_forbidden_seat(args.seat, verb)
    if refused is not None:
        return refused
    if args.cmd == "halt" and args.clear:
        # Human-only (R22): the ledger HaltCleared + ApprovalRecord.
        by = _human_by(args.by, verb)
        return _halt_clear(by, args.reason or "", settings)
    if args.cmd == "autonomy":
        # Human-only (R17, R40): ConfigChanged plus a journal note, one batch.
        by = _human_by(args.by, verb)

        async def _autonomy_use(_tools: list[Tool]) -> int:
            return _set_autonomy(args.policy, by, settings)

        return _run_wired(verb, args.seat, settings, ("risk.halt_status",), _autonomy_use)
    return _run_wired(verb, args.seat, settings, ("risk.halt_status",), _call_use(verb, 0, {}))


def _killswitch_clear(by: str, reason: str, settings: Settings, strategy: str | None = None) -> int:
    """Append ``KillSwitchCleared`` plus the ``killswitch_clear`` approval."""
    verb = "killswitch clear"
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        clock = WallClock()
        switch = KillSwitch(
            clock,
            store=store,
            killswitch_path=killswitch_file(Path("var") / "desk"),
        )
        try:
            approval = _signed_clear("killswitch_clear", by, reason)
        except oc.OperatorChoiceError as exc:
            _say(sys.stderr, str(exc))
            return EXIT_CONFIG
        try:
            if strategy is None:
                switch.request_clear(
                    approval, reason, ts_utc=format_ts_utc(clock.now()), source="paper"
                )
            else:
                clear_strategy_kill(
                    store, approval, strategy, reason, ts_utc=format_ts_utc(clock.now())
                )
        except (ClearRefused, ValueError, sqlite3.IntegrityError, LedgerInconsistent) as exc:
            return _tool_error(verb, "killswitch_clear_refused", str(exc))
    finally:
        store.close()
    result = {"ok": True, "killswitch": "cleared", "by": approval.approved_by, "reason": reason}
    if strategy is not None:
        result["strategy"] = strategy
    _say(sys.stdout, json.dumps(result))
    return EXIT_OK


def _strategy_kill_set(strategy: str, reason: str, by: str, settings: Settings) -> int:
    """Append ``StrategyKillSet`` for one strategy; human only (RSK-02)."""
    verb = "killswitch set"
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        clock = WallClock()
        try:
            row = set_strategy_kill(store, strategy, reason, by, ts_utc=format_ts_utc(clock.now()))
        except (ValueError, sqlite3.IntegrityError, LedgerInconsistent) as exc:
            return _tool_error(verb, "strategy_kill_refused", str(exc))
    finally:
        store.close()
    result = {
        "ok": True,
        "killswitch": "set",
        "strategy": strategy,
        "by": by,
        "reason": reason,
        "recorded": row is not None,
    }
    _say(sys.stdout, json.dumps(result))
    return EXIT_OK


def _killswitch(args: argparse.Namespace, settings: Settings) -> int:
    verb = f"killswitch {args.cmd}"
    if args.cmd == "clear":
        # Human-only (R22): the ledger KillSwitchCleared + ApprovalRecord.
        # No seat: the human identity in --by is the authorization.
        by = _human_by(args.by, verb)
        return _killswitch_clear(by, args.reason, settings, args.strategy)
    if args.cmd == "set" and args.strategy is not None:
        # Human-only (RSK-02): a strategy kill row; the desk-wide set below is unchanged.
        by = _human_by(args.by, verb)
        return _strategy_kill_set(args.strategy, args.reason, by, settings)
    if args.cmd == "set":
        return _run_wired(
            verb,
            "risk",
            settings,
            ("risk.kill_switch",),
            _call_use(verb, 0, {"action": "set", "reason": args.reason}),
        )
    if args.cmd == "flatten":
        return _run_wired(
            verb,
            "risk",
            settings,
            ("risk.kill_switch",),
            _call_use(
                verb,
                0,
                {"action": "flatten_request", "reason": args.reason},
                check=_unflattened_lines,
            ),
        )
    return _run_wired(verb, "risk", settings, ("risk.halt_status",), _call_use(verb, 0, {}))


def _promotion_demote(args: argparse.Namespace, settings: Settings) -> int:
    """Roll one strategy down one stage in one ledger row (PRM-04); human only."""
    verb = "promotion demote"
    by = _human_by(args.by, verb)
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        clock = WallClock()
        try:
            row = demote(
                store,
                args.strategy,
                by=by,
                reason=args.reason,
                ts_utc=format_ts_utc(clock.now()),
            )
        except (ValueError, sqlite3.IntegrityError, LedgerInconsistent) as exc:
            return _tool_error(verb, "promotion_demote_refused", str(exc))
    finally:
        store.close()
    result = {
        "ok": True,
        "promotion": "demoted",
        "strategy": args.strategy,
        "to_stage": row["payload"]["to_stage"],
        "by": by,
        "reason": args.reason,
    }
    _say(sys.stdout, json.dumps(result))
    return EXIT_OK


def _ticket_title(mint: str | None, status: str | None) -> str:
    """Text after the ticket id: mint and status when the operator supplied them."""
    return " ".join(part for part in (mint, status) if part) or "lead"


def _ticket_next(store: LedgerStore, ts_utc: str, verb: str) -> int:
    try:
        ticket_id = reserve_ticket(
            store,
            ts_utc=ts_utc,
            source="paper",
            correlation_id="desk",
            seat="desk",
        )
    except TicketAllocationFailed as exc:
        return _tool_error(verb, exc.code, exc.message)
    _say(sys.stdout, json.dumps({"ok": True, "ticket_id": ticket_id}))
    return EXIT_OK


def _append_filled_ticket(store: LedgerStore, ts_utc: str, ticket_id: str, title: str) -> None:
    store.append(
        ts_utc=ts_utc,
        source="paper",
        correlation_id="desk",
        idempotency_key=filled_ticket_key(ticket_id),
        type="JournalNote",
        payload={
            "source": "paper",
            "seat": "desk",
            "note_kind": "ticket",
            "text": f"{ticket_id} {title}",
            "refs": [ticket_id],
        },
    )


def _ticket_create(store: LedgerStore, args: argparse.Namespace, ts_utc: str, verb: str) -> int:
    """Fill ``--ticket`` when that id is free, or allocate a filled ticket."""
    if args.ticket is not None:
        ticket_id = args.ticket
        if store.by_key(filled_ticket_key(ticket_id)) is not None:
            return _tool_error(verb, "ticket_taken", f"ticket already exists: {ticket_id}")
        try:
            _append_filled_ticket(store, ts_utc, ticket_id, _ticket_title(args.mint, args.status))
        except sqlite3.IntegrityError:
            return _tool_error(verb, "ticket_taken", f"ticket already exists: {ticket_id}")
    else:
        try:
            ticket_id = allocate_ticket(
                store,
                ts_utc=ts_utc,
                source="paper",
                correlation_id="desk",
                seat="desk",
                title=_ticket_title(args.mint, args.status),
            )
        except TicketAllocationFailed as exc:
            return _tool_error(verb, exc.code, exc.message)
    _say(sys.stdout, json.dumps({"ok": True, "ticket_id": ticket_id}))
    return EXIT_OK


def _ticket_list(store: LedgerStore) -> int:
    """List ticket ids once each. A reservation and its filled row are one id."""
    tickets: list[str] = []
    seen: set[str] = set()
    for note in store.read(types=["JournalNote"], limit=None):
        payload = note.get("payload")
        if not isinstance(payload, dict) or payload.get("note_kind") != "ticket":
            continue
        refs = payload.get("refs") or []
        if not refs:
            continue
        ticket_id = str(refs[0])
        if ticket_id in seen:
            continue
        seen.add(ticket_id)
        tickets.append(ticket_id)
    _say(sys.stdout, json.dumps({"ok": True, "tickets": tickets}))
    return EXIT_OK


def _ticket_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Reserve, fill, and list paper tickets over the canonical ledger (R29, R33).

    ``next`` reserves an id. ``create --ticket`` fills that reservation, or
    writes a new filled row when the id is free. A filled id cannot be created
    again. ``create`` without ``--ticket`` still allocates a filled ticket.
    """
    verb = f"ticket {args.cmd}"
    store = LedgerStore(str(PAPER_LEDGER_PATH))
    try:
        ensure_paper_genesis(store, settings.risk)
        ts_utc = format_ts_utc(WallClock().now())
        if args.cmd == "next":
            return _ticket_next(store, ts_utc, verb)
        if args.cmd == "create":
            return _ticket_create(store, args, ts_utc, verb)
        if args.cmd == "list":
            return _ticket_list(store)
    finally:
        store.close()
    return _not_implemented(verb)
