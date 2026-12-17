"""Offline by default: every test runs with outbound HTTP and websocket connects blocked.

Patches the class-specific transport methods, so `httpx.MockTransport` (a different
class) still serves recorded responses. Websocket connects are blocked at both the
modern path (`websockets.asyncio.client.connect`) and the top-level alias.
"""

from __future__ import annotations

import sys
from typing import Any

import httpx
import pytest
import websockets
import websockets.asyncio.client

import pumpgrok.core.approvals as approvals
import pumpgrok.core.operator_authority as operator_authority
import pumpgrok.engine.monitor
from harness import NetworkBlocked
from operator_harness import (
    TestOperator,
    install_operator,
    reset_operator,
    sign_human_record,
    write_operator_pin,
)
from pumpgrok.core.manifests import EXPECTED_SEAT_IDS, roster_tool_names
from pumpgrok.ledger import operator_choices as oc

_MESSAGE = "outbound network is blocked in tests; use httpx.MockTransport"


def _blocked_sync(*_args: Any, **_kwargs: Any) -> Any:
    raise NetworkBlocked(_MESSAGE)


async def _blocked_async(*_args: Any, **_kwargs: Any) -> Any:
    raise NetworkBlocked(_MESSAGE)


@pytest.fixture(autouse=True)
def _pinned_test_operator(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
):
    """Every test sees a generated operator pin. Production still reads the repo file."""
    operator = TestOperator.generate()
    path = tmp_path_factory.mktemp("operator-pin") / "operator_authority.json"
    write_operator_pin(path, operator)
    monkeypatch.setattr(operator_authority, "PIN_PATH", path)

    def _accept(message: str) -> str:
        return operator.sign(message)

    for target in (
        "pumpgrok.cli.operator_io.accept_signature",
        "pumpgrok.cli.approve.accept_signature",
        "pumpgrok.cli.onboarding.accept_signature",
        "pumpgrok.cli.verbs_ops.accept_signature",
        "pumpgrok.cli.verbs_state.accept_signature",
    ):
        monkeypatch.setattr(target, _accept)
    token = install_operator(operator)
    original = approvals.record_human_approval

    def _record_signed(store: Any, record: Any, **kwargs: Any) -> Any:
        return original(store, sign_human_record(record), **kwargs)

    monkeypatch.setattr(approvals, "record_human_approval", _record_signed)
    for module in list(sys.modules.values()):
        if getattr(module, "record_human_approval", None) is original:
            monkeypatch.setattr(module, "record_human_approval", _record_signed)
    yield operator
    reset_operator(token)


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _blocked_sync)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _blocked_async)
    monkeypatch.setattr(websockets.asyncio.client, "connect", _blocked_sync)
    monkeypatch.setattr(websockets, "connect", _blocked_sync)
    monkeypatch.setattr(pumpgrok.engine.monitor, "connect", _blocked_sync)


@pytest.fixture
def roster_operator_grants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Grant each seat every tool its own roster lists, without writing ledger rows.

    The production gate reads grants from ConfigChanged rows in the paper ledger. Tests that
    assert that ledger exactly (for example an empty event list) cannot carry those rows, so
    they opt in here and the grant is supplied at the gate. The roster still decides: a seat
    never receives a tool its own roster does not list.
    """

    def allows(_self: oc.OperatorGrants, seat: str, tool: str) -> bool:
        if seat not in EXPECTED_SEAT_IDS:
            return False
        return tool in roster_tool_names(oc.DEFAULT_CONTRACTS_DIR, seat)

    monkeypatch.setattr(oc.OperatorGrants, "allows", allows)
