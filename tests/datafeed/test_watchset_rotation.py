"""Continuous discovery: a full watch set rotates stale candidates, never held mints."""

from __future__ import annotations

import base64
import hashlib
import random
import struct
from pathlib import Path

from pumpgrok.datafeed.bridge import ObservationBridge
from pumpgrok.datafeed.feed_loop import WATCH_CAPACITY
from pumpgrok.datafeed.logs import PUMP_PROGRAM_ID, LogsFeed
from pumpgrok.datafeed.mintbook import MintBook
from pumpgrok.datafeed.portal import PortalFeed
from pumpgrok.datafeed.readonly import ReadOnlyBoundary
from pumpgrok.datafeed.resync import RollingWindowLimiter
from pumpgrok.datafeed.watchset import WatchSet
from pumpgrok.events.models import EventKind
from pumpgrok.events.sources import SourceSupervisor
from pumpgrok.replay.clock import FixtureClock

TS = "2026-01-01T00:00:00.000000Z"
START = 1_767_225_600.0
ENDPOINT = "wss://feed.example.test/ws"
_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
TRADE_DISC = hashlib.sha256(b"event:TradeEvent").digest()[:8]


class StepClock(FixtureClock):
    async def sleep(self, seconds: float) -> None:
        self.advance_to(self.now() + seconds)


def _b58(raw: bytes) -> str:
    number = int.from_bytes(raw, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = _ALPHABET[rem] + out
    pad = len(raw) - len(raw.lstrip(b"\0"))
    return "1" * pad + out


def _pubkey(index: int) -> tuple[bytes, str]:
    raw = bytes([index]) * 32
    return raw, _b58(raw)


_MINT_RAW, MINT = _pubkey(1)
OTHER_RAW, OTHER = _pubkey(2)
USER_RAW, _USER = _pubkey(3)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _i64(value: int) -> bytes:
    return struct.pack("<q", value)


def _encode_trade(*, mint_raw: bytes) -> bytes:
    text = b"swap"
    return b"".join(
        [
            TRADE_DISC,
            mint_raw,
            _u64(1_000),
            _u64(500),
            b"\x01",
            USER_RAW,
            _i64(1_767_225_600),
            _u64(30_000),
            _u64(900_000),
            _u64(7),
            _u64(8),
            bytes(32),
            _u64(0),
            _u64(0),
            bytes(32),
            _u64(0),
            _u64(0),
            b"\x00",
            _u64(0),
            _u64(0),
            _u64(0),
            _i64(0),
            struct.pack("<I", len(text)) + text,
            b"\x00",
        ]
    )


class Transport:
    async def send(self, url: str, frame: dict[str, object]) -> object:
        assert url == ENDPOINT
        return {"jsonrpc": "2.0", "id": frame.get("id"), "result": 1}


class ScriptedFrames:
    def __init__(self, script: list[object]) -> None:
        self._script = list(script)

    async def next_frame(self) -> object:
        return self._script.pop(0)

    async def reconnect(self) -> None:
        return None


class Bus:
    def __init__(self) -> None:
        self.events: list[object] = []

    async def publish(self, event: object) -> None:
        self.events.append(event)


class Recorder:
    def record(self, observation: object) -> None:
        del observation

    def record_gap(self, gap: object) -> None:
        del gap


def test_admitting_past_capacity_keeps_rotating_stale_candidates() -> None:
    watch = WatchSet(max_watched_mints=WATCH_CAPACITY)
    book = MintBook(watch=watch)
    mints = [f"Mint{index:03d}" for index in range(WATCH_CAPACITY + 8)]
    for mint in mints:
        assert book.admit_created(mint, TS) is True
    assert len(book) == WATCH_CAPACITY
    assert watch.overflow == 0
    assert watch.rotated == 8
    for mint in mints[:8]:
        assert book.record(mint) is None
        assert mint not in watch
    for mint in mints[8:]:
        assert mint in watch
        assert book.record(mint) is not None


def test_open_position_mint_is_never_rotated_out() -> None:
    watch = WatchSet(max_watched_mints=4)
    book = MintBook(watch=watch)
    assert book.admit_created("POS", TS) is True
    assert watch.pin("POS") is True
    for mint in ("C1", "C2", "C3"):
        assert book.admit_created(mint, TS) is True
    assert book.admit_created("NEW", TS) is True
    assert "POS" in watch
    assert watch.held == ("POS",)
    assert "NEW" in watch
    assert book.record("POS") is not None
    assert watch.overflow == 0
    assert watch.rotated == 1


def test_all_held_slots_fail_closed_and_drop_the_new_launch() -> None:
    watch = WatchSet(max_watched_mints=3)
    book = MintBook(watch=watch)
    for mint in ("H1", "H2", "H3"):
        assert watch.pin(mint) is True
    assert book.admit_created("NEW", TS) is False
    assert "NEW" not in watch
    assert watch.held == ("H1", "H2", "H3")
    assert watch.overflow == 1
    assert watch.rotated == 0


def test_migrated_candidate_is_rotated_before_a_live_candidate() -> None:
    watch = WatchSet(max_watched_mints=2)
    book = MintBook(watch=watch)
    assert book.admit_created("LIVE", TS) is True
    assert book.admit_created("DEAD", TS) is True
    assert book.mark_migrated("DEAD", TS) is True
    watch.touch("LIVE")
    assert book.admit_created("NEW", TS) is True
    assert "DEAD" not in watch
    assert "LIVE" in watch
    assert "NEW" in watch
    assert book.record("DEAD") is None


def test_pending_buy_pin_survives_rotation_pressure() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.admit_candidate("BUY") is True
    assert watch.admit_candidate("OLD") is True
    assert watch.pin("BUY") is True
    assert watch.admit_candidate("NEW") is True
    assert "BUY" in watch
    assert watch.held == ("BUY",)
    assert "OLD" not in watch
    watch.unpin("BUY")
    assert "BUY" in watch
    assert watch.held == ()


async def test_evicted_mint_is_released_and_later_trades_count_unwatched(tmp_path: Path) -> None:
    clock = StepClock(START)
    supervisor = SourceSupervisor(clock, random.Random(0), path=tmp_path / "cursor.db")
    bus = Bus()
    recorder = Recorder()
    bridge = ObservationBridge(bus=bus, recorder=recorder)  # type: ignore[arg-type]
    transport = Transport()
    boundary = ReadOnlyBoundary(endpoint=ENDPOINT, transport=transport)
    limiter = RollingWindowLimiter(clock, limit=30, window_s=10.0)
    watch = WatchSet(max_watched_mints=1)
    book = MintBook(watch=watch)
    create_old = {
        "txType": "create",
        "mint": OTHER,
        "name": "Old",
        "symbol": "OLD",
        "signature": "SIG-OLD",
    }
    create_new = {
        "txType": "create",
        "mint": MINT,
        "name": "New",
        "symbol": "NEW",
        "signature": "SIG-NEW",
    }
    portal = PortalFeed(
        boundary=boundary,
        frames=ScriptedFrames([create_old, create_new]),
        clock=clock,
        supervisor=supervisor,
        mintbook=book,
        bridge=bridge,
        limiter=limiter,
    )
    supervisor.note_frame()
    await portal.pump_once()
    await portal.pump_once()
    assert OTHER not in watch
    assert MINT in watch
    assert book.record(OTHER) is None
    assert book.record(MINT) is not None
    trade = _encode_trade(mint_raw=OTHER_RAW)
    logs_payload = {
        "jsonrpc": "2.0",
        "method": "logsNotification",
        "params": {
            "result": {
                "context": {"slot": 1},
                "value": {
                    "signature": "SIG-TRADE",
                    "err": None,
                    "logs": [
                        f"Program {PUMP_PROGRAM_ID} invoke [1]",
                        "Program data: " + base64.b64encode(trade).decode("ascii"),
                        f"Program {PUMP_PROGRAM_ID} success",
                    ],
                },
            },
            "subscription": 7,
        },
    }
    logs = LogsFeed(
        boundary=boundary,
        frames=ScriptedFrames([logs_payload]),
        clock=clock,
        supervisor=supervisor,
        watch=watch,
        bridge=bridge,
        limiter=limiter,
    )
    await logs.pump_once()
    assert logs.stats.unwatched == 1
    created = [
        event for event in bus.events if getattr(event, "kind", None) is EventKind.token_created
    ]
    assert len(created) == 2
    supervisor.close()
