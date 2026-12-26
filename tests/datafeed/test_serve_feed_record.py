"""Live serve feed recording: opt-out, continuous cap, and intact curve ticks."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from pumpgrok.core.risk_budget import RiskBudget
from pumpgrok.datafeed import feed_loop
from pumpgrok.datafeed.transport import WebsocketSession
from pumpgrok.replay.clock import FixtureClock, WallClock
from pumpgrok.replay.live_recorder import FEED_NAME, LiveRecorder
from pumpgrok.risk.limits import EngineLimits

_PORTAL_URL = "wss://portal.example.invalid/api/data"
_RPC_URL = "https://rpc.example.invalid"
_MINT = "4Nd1mPzVrz5nJWKY7VFJzHFDvxJrQZqZqZqZqZqZqZqZ"
_CREATE_FRAME = {
    "txType": "create",
    "mint": _MINT,
    "signature": "5VERv8pNwcbxQZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZ",
    "name": "Scripted Token",
    "symbol": "SCR",
}
_CLOSE: object = object()


class _FakeSocket:
    def __init__(self, replies: Any) -> None:
        self.sent: list[dict[str, object]] = []
        self._replies = replies
        self._incoming: asyncio.Queue[object] = asyncio.Queue()

    async def send(self, data: str) -> None:
        frame = json.loads(data)
        assert isinstance(frame, dict)
        self.sent.append(frame)
        for message in self._replies(frame):
            await self._incoming.put(json.dumps(message))

    def __aiter__(self) -> AsyncIterator[object]:
        return self

    async def __anext__(self) -> object:
        item = await self._incoming.get()
        if item is _CLOSE:
            raise StopAsyncIteration
        return item

    async def close(self) -> None:
        await self._incoming.put(_CLOSE)


class _FakeConnect:
    def __init__(self, socket: _FakeSocket) -> None:
        self._socket = socket

    async def __aenter__(self) -> _FakeSocket:
        return self._socket

    async def __aexit__(self, *exc: object) -> bool:
        return False


def _connect_for(socket: _FakeSocket) -> Any:
    def connect_fn(url: str, **kwargs: object) -> _FakeConnect:
        del url, kwargs
        return _FakeConnect(socket)

    return connect_fn


def _portal_replies(frame: dict[str, object]) -> list[dict[str, object]]:
    return [{"message": f"Successfully subscribed: {frame.get('method')}"}]


def _logs_replies(frame: dict[str, object]) -> list[dict[str, object]]:
    return [{"jsonrpc": "2.0", "id": frame.get("id"), "result": 987654}]


class _FakeHttp:
    def __init__(self) -> None:
        self.sent: list[dict[str, object]] = []

    async def send(self, url: str, frame: dict[str, object]) -> object:
        del url
        self.sent.append(frame)
        return {"jsonrpc": "2.0", "id": frame.get("id"), "result": {}}


def test_configure_serve_recorder_caps_continuous_serve(tmp_path: Path) -> None:
    recorder = LiveRecorder(tmp_path, clock=FixtureClock(1_767_225_600.0))
    feed_loop.configure_serve_recorder(recorder, record_feed=True, once=False)
    assert recorder._feed_max_bytes == feed_loop.LIVE_SERVE_FEED_MAX_BYTES
    assert recorder._record_feed is True


def test_configure_serve_recorder_leaves_once_unbounded(tmp_path: Path) -> None:
    recorder = LiveRecorder(tmp_path, clock=FixtureClock(1_767_225_600.0))
    feed_loop.configure_serve_recorder(recorder, record_feed=True, once=True)
    assert recorder._feed_max_bytes is None
    assert recorder._record_feed is True


def test_configure_serve_recorder_honours_opt_out(tmp_path: Path) -> None:
    recorder = LiveRecorder(tmp_path, clock=FixtureClock(1_767_225_600.0))
    feed_loop.configure_serve_recorder(recorder, record_feed=False, once=False)
    assert recorder._record_feed is False


def test_serve_once_without_feed_recording_keeps_ticks_and_ledger(tmp_path: Path) -> None:
    def portal_replies(frame: dict[str, object]) -> list[dict[str, object]]:
        replies = _portal_replies(frame)
        if frame.get("method") == "subscribeNewToken":
            replies.append(_CREATE_FRAME)
        return replies

    portal_socket = _FakeSocket(portal_replies)
    logs_socket = _FakeSocket(_logs_replies)
    sockets = {_PORTAL_URL: portal_socket, "wss://rpc.example.invalid": logs_socket}

    def factory(url: str) -> WebsocketSession:
        return WebsocketSession(url, connect_fn=_connect_for(sockets[url]))

    result = feed_loop.serve_once(
        endpoint=_RPC_URL,
        transport=_FakeHttp(),
        clock=WallClock(),
        data_dir=tmp_path,
        budget=RiskBudget(),
        limits=EngineLimits(),
        once=True,
        rng_seed=7,
        portal_ws_url=_PORTAL_URL,
        pump_window_s=0.5,
        session_factory=factory,
        record_feed=False,
    )
    assert result == 0
    ticks = tmp_path / "live-ticks"
    assert not (ticks / FEED_NAME).exists()
    assert (tmp_path / "ledger.sqlite").is_file()
    assert (tmp_path / "live-cursor.sqlite").is_file()
