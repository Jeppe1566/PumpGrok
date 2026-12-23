"""Live-serve RPC auth: settings key on the configured host only.

Fake keys and test doubles only. No real provider is contacted. The key must
appear on HTTP reads and on the logs websocket, never on PumpPortal, and never
in logs, exceptions, recordings or ledger rows.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
from pydantic import SecretStr

from pumpgrok.core.risk_budget import RiskBudget
from pumpgrok.datafeed import feed_loop
from pumpgrok.datafeed import transport as feed_transport
from pumpgrok.datafeed.transport import (
    HttpxJsonRpc,
    WebsocketSession,
    endpoint_carries_credential,
    rpc_key_for_endpoint,
)
from pumpgrok.replay.clock import WallClock
from pumpgrok.risk.limits import EngineLimits

FAKE_KEY = "fake-rpc-key-TESTONLY1"  # pragma: allowlist secret
_RPC_URL = "https://rpc.example.invalid"
_RPC_WS = "wss://rpc.example.invalid"
_PORTAL_URL = "wss://portal.example.invalid/api/data"
_OTHER_RPC = "https://other.example.invalid"
_MINT = "4Nd1mPzVrz5nJWKY7VFJzHFDvxJrQZqZqZqZqZqZqZqZ"
_CREATE_FRAME = {
    "txType": "create",
    "mint": _MINT,
    "signature": "5VERv8pNwcbxQZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZqZ",
    "name": "Scripted Token",
    "symbol": "SCR",
}
_CLOSE: object = object()


def test_credential_query_and_userinfo_are_detected() -> None:
    assert endpoint_carries_credential(f"{_RPC_URL}/?api-key={FAKE_KEY}")
    assert endpoint_carries_credential("https://user:planted@rpc.example.invalid")
    assert not endpoint_carries_credential(_RPC_URL)


def test_key_is_selected_only_for_a_configured_rpc_host() -> None:
    key = SecretStr(FAKE_KEY)
    matched = rpc_key_for_endpoint(_RPC_URL, [_RPC_URL], key)
    assert matched.get_secret_value() == FAKE_KEY
    other = rpc_key_for_endpoint(_OTHER_RPC, [_RPC_URL], key)
    assert other.get_secret_value() == ""
    empty = rpc_key_for_endpoint(_RPC_URL, [_RPC_URL], SecretStr(""))
    assert empty.get_secret_value() == ""


class _FakeResponse:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, object]:
        return {"jsonrpc": "2.0", "result": {}, "id": 1}


class _CapturingHttpClient:
    captured: ClassVar[dict[str, Any]] = {}

    def __init__(self, **kwargs: Any) -> None:
        del kwargs

    async def __aenter__(self) -> _CapturingHttpClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def post(
        self, url: str, json: dict[str, object], headers: dict[str, str] | None = None
    ) -> _FakeResponse:
        del json
        _CapturingHttpClient.captured = {"url": url, "headers": dict(headers or {})}
        return _FakeResponse()


class _FailingHttpClient(_CapturingHttpClient):
    async def post(
        self, url: str, json: dict[str, object], headers: dict[str, str] | None = None
    ) -> _FakeResponse:
        del json, headers
        raise httpx.ConnectError(f"connect failed {FAKE_KEY} {url}")


async def test_http_read_sends_api_key_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(feed_transport.httpx, "AsyncClient", _CapturingHttpClient)
    rpc = HttpxJsonRpc(api_key=SecretStr(FAKE_KEY))
    await rpc.send(_RPC_URL, {"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo", "params": []})
    assert _CapturingHttpClient.captured["headers"]["x-api-key"] == FAKE_KEY
    assert FAKE_KEY not in str(_CapturingHttpClient.captured["url"])


async def test_http_read_keyless_sends_no_auth_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(feed_transport.httpx, "AsyncClient", _CapturingHttpClient)
    rpc = HttpxJsonRpc()
    await rpc.send(_RPC_URL, {"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo", "params": []})
    assert "x-api-key" not in _CapturingHttpClient.captured["headers"]


async def test_http_failure_does_not_echo_the_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(feed_transport.httpx, "AsyncClient", _FailingHttpClient)
    rpc = HttpxJsonRpc(api_key=SecretStr(FAKE_KEY))
    with pytest.raises(RuntimeError, match="JSON-RPC request failed") as caught:
        await rpc.send(
            _RPC_URL, {"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo", "params": []}
        )
    assert FAKE_KEY not in str(caught.value)
    assert FAKE_KEY not in repr(caught.value)
    assert caught.value.__cause__ is None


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


def _portal_replies(frame: dict[str, object]) -> list[dict[str, object]]:
    replies = [{"message": f"Successfully subscribed: {frame.get('method')}"}]
    if frame.get("method") == "subscribeNewToken":
        replies.append(_CREATE_FRAME)
    return replies


def _logs_replies(frame: dict[str, object]) -> list[dict[str, object]]:
    return [{"jsonrpc": "2.0", "id": frame.get("id"), "result": 987654}]


async def test_logs_websocket_sends_api_key_header() -> None:
    seen: dict[str, object] = {}
    socket = _FakeSocket(_logs_replies)

    def connect_fn(url: str, **kwargs: object) -> _FakeConnect:
        seen["url"] = url
        seen["headers"] = kwargs.get("additional_headers")
        return _FakeConnect(socket)

    session = WebsocketSession(_RPC_WS, connect_fn=connect_fn, api_key=SecretStr(FAKE_KEY))
    try:
        await session.send(
            {"jsonrpc": "2.0", "id": 1, "method": "logsSubscribe", "params": []},
            is_response=lambda payload: payload.get("id") == 1,
        )
    finally:
        await session.aclose()
    headers = seen["headers"]
    assert isinstance(headers, dict)
    assert headers["x-api-key"] == FAKE_KEY
    assert FAKE_KEY not in str(seen["url"])
    assert "api-key=" not in str(seen["url"])


async def test_keyless_websocket_sends_no_auth_header() -> None:
    seen: dict[str, object] = {}
    socket = _FakeSocket(_logs_replies)

    def connect_fn(url: str, **kwargs: object) -> _FakeConnect:
        seen["url"] = url
        seen["kwargs"] = kwargs
        return _FakeConnect(socket)

    session = WebsocketSession(_RPC_WS, connect_fn=connect_fn)
    try:
        await session.send(
            {"jsonrpc": "2.0", "id": 1, "method": "logsSubscribe", "params": []},
            is_response=lambda payload: payload.get("id") == 1,
        )
    finally:
        await session.aclose()
    kwargs = seen["kwargs"]
    assert isinstance(kwargs, dict)
    assert "additional_headers" not in kwargs


async def test_connect_failure_log_and_error_omit_the_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _Boom:
        async def __aenter__(self) -> _FakeSocket:
            raise ConnectionError(f"HTTP 401 {FAKE_KEY}")

        async def __aexit__(self, *exc: object) -> bool:
            return False

    def connect_fn(url: str, **kwargs: object) -> _Boom:
        del url, kwargs
        return _Boom()

    session = WebsocketSession(_RPC_WS, connect_fn=connect_fn, api_key=SecretStr(FAKE_KEY))
    with caplog.at_level(logging.WARNING), pytest.raises(RuntimeError) as caught:
        await session.send(
            {"jsonrpc": "2.0", "id": 1, "method": "logsSubscribe", "params": []},
            is_response=lambda payload: payload.get("id") == 1,
        )
    await session.aclose()
    assert FAKE_KEY not in str(caught.value)
    assert FAKE_KEY not in caplog.text


def _scan_tree(root: Path, secret: str) -> None:
    if not root.exists():
        return
    for path in root.rglob("*"):
        if path.is_file():
            blob = path.read_bytes()
            assert secret.encode("utf-8") not in blob, path


def test_serve_once_authenticates_rpc_only_and_keeps_key_out_of_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Default session factory: HTTP and logs WS carry the key; portal does not."""
    captured_ws: list[dict[str, object]] = []
    portal_socket = _FakeSocket(_portal_replies)
    logs_socket = _FakeSocket(_logs_replies)
    sockets = {_PORTAL_URL: portal_socket, _RPC_WS: logs_socket}

    def connect_fn(url: str, **kwargs: object) -> _FakeConnect:
        captured_ws.append({"url": url, "headers": kwargs.get("additional_headers")})
        return _FakeConnect(sockets[url])

    monkeypatch.setattr(feed_transport, "connect", connect_fn)
    monkeypatch.setattr(feed_transport.httpx, "AsyncClient", _CapturingHttpClient)

    http = HttpxJsonRpc(api_key=SecretStr(FAKE_KEY))
    with caplog.at_level(logging.DEBUG):
        result = feed_loop.serve_once(
            endpoint=_RPC_URL,
            transport=http,
            clock=WallClock(),
            data_dir=tmp_path,
            budget=RiskBudget(),
            limits=EngineLimits(),
            once=True,
            rng_seed=7,
            portal_ws_url=_PORTAL_URL,
            pump_window_s=0.5,
            rpc_api_key=SecretStr(FAKE_KEY),
        )
    assert result == 0
    portal_calls = [row for row in captured_ws if row["url"] == _PORTAL_URL]
    logs_calls = [row for row in captured_ws if row["url"] == _RPC_WS]
    assert portal_calls
    assert logs_calls
    for row in portal_calls:
        assert row["headers"] in (None, {})
        assert FAKE_KEY not in str(row["url"])
    for row in logs_calls:
        headers = row["headers"]
        assert isinstance(headers, dict)
        assert headers["x-api-key"] == FAKE_KEY
        assert FAKE_KEY not in str(row["url"])
    assert FAKE_KEY not in caplog.text
    _scan_tree(tmp_path, FAKE_KEY)
    feed_log = tmp_path / "live-ticks" / "feed.jsonl"
    if feed_log.is_file():
        assert FAKE_KEY not in feed_log.read_text(encoding="utf-8")
    ledger = tmp_path / "ledger.sqlite"
    if ledger.is_file():
        assert FAKE_KEY.encode("utf-8") not in ledger.read_bytes()


def test_serve_once_keyless_does_not_attach_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured_ws: list[dict[str, object]] = []
    portal_socket = _FakeSocket(_portal_replies)
    logs_socket = _FakeSocket(_logs_replies)
    sockets = {_PORTAL_URL: portal_socket, _RPC_WS: logs_socket}

    def connect_fn(url: str, **kwargs: object) -> _FakeConnect:
        captured_ws.append({"url": url, "headers": kwargs.get("additional_headers")})
        return _FakeConnect(sockets[url])

    monkeypatch.setattr(feed_transport, "connect", connect_fn)

    class _FakeHttp:
        async def send(self, url: str, frame: dict[str, object]) -> object:
            del url
            return {"jsonrpc": "2.0", "id": frame.get("id"), "result": {}}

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
    )
    assert result == 0
    assert captured_ws
    for row in captured_ws:
        assert row["headers"] in (None, {})
