"""CLI live serve: settings key, credentialed --rpc refusal, keyless unchanged."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from pumpgrok.cli import main as cli_main
from pumpgrok.datafeed import feed_loop
from pumpgrok.datafeed import transport as datafeed_transport

FAKE_KEY = "fake-rpc-key-TESTONLY1"  # pragma: allowlist secret
_RPC = "https://rpc.example.invalid"
_OTHER = "https://api.mainnet-beta.solana.com"


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.upper().startswith("PUMPGROK_"):
            monkeypatch.delenv(name, raising=False)


def _stub_serve(monkeypatch: pytest.MonkeyPatch, seen: dict[str, Any]) -> None:
    def fake_make(endpoint: str, *, api_key: SecretStr | None = None) -> object:
        seen["endpoint"] = endpoint
        seen["http_key"] = "" if api_key is None else api_key.get_secret_value()
        return object()

    def fake_serve(**kwargs: Any) -> int:
        key = kwargs.get("rpc_api_key")
        seen["serve_key"] = "" if key is None else key.get_secret_value()
        seen["serve_endpoint"] = kwargs.get("endpoint")
        seen["record_feed"] = kwargs.get("record_feed")
        return 0

    monkeypatch.setattr(datafeed_transport, "make_read_transport", fake_make)
    monkeypatch.setattr(feed_loop, "serve_once", fake_serve)


def test_matching_rpc_host_takes_key_from_settings(
    clean_env: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PUMPGROK_RPC__ENDPOINTS", f'["{_RPC}"]')
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", FAKE_KEY)
    seen: dict[str, Any] = {}
    _stub_serve(monkeypatch, seen)
    code = cli_main(["live", "serve", "--rpc", _RPC, "--once"])
    captured = capsys.readouterr()
    assert code == 0
    assert seen["http_key"] == FAKE_KEY
    assert seen["serve_key"] == FAKE_KEY
    assert FAKE_KEY not in captured.out
    assert FAKE_KEY not in captured.err


def test_unmatched_rpc_host_does_not_receive_the_key(
    clean_env: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PUMPGROK_RPC__ENDPOINTS", f'["{_RPC}"]')
    monkeypatch.setenv("PUMPGROK_RPC__API_KEY", FAKE_KEY)
    seen: dict[str, Any] = {}
    _stub_serve(monkeypatch, seen)
    code = cli_main(["live", "serve", "--rpc", _OTHER, "--once"])
    captured = capsys.readouterr()
    assert code == 0
    assert seen["http_key"] == ""
    assert seen["serve_key"] == ""
    assert FAKE_KEY not in captured.out
    assert FAKE_KEY not in captured.err


def test_keyless_live_serve_still_starts(
    clean_env: None,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PUMPGROK_RPC__ENDPOINTS", f'["{_OTHER}"]')
    seen: dict[str, Any] = {}
    _stub_serve(monkeypatch, seen)
    code = cli_main(["live", "serve", "--rpc", _OTHER, "--once"])
    assert code == 0
    assert seen["http_key"] == ""
    assert seen["serve_endpoint"] == _OTHER
    assert seen["record_feed"] is True


def test_no_record_feed_flag_is_passed_to_serve(
    clean_env: None,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PUMPGROK_RPC__ENDPOINTS", f'["{_OTHER}"]')
    seen: dict[str, Any] = {}
    _stub_serve(monkeypatch, seen)
    code = cli_main(["live", "serve", "--rpc", _OTHER, "--once", "--no-record-feed"])
    assert code == 0
    assert seen["record_feed"] is False


@pytest.mark.parametrize(
    "endpoint",
    [
        f"{_RPC}/?api-key={FAKE_KEY}",
        f"{_RPC}/?token={FAKE_KEY}",
        "https://user:planted-secret@rpc.example.invalid",
    ],
)
def test_credentialed_rpc_flag_is_refused_without_echo(
    clean_env: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    endpoint: str,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    seen: dict[str, Any] = {}
    _stub_serve(monkeypatch, seen)
    code = cli_main(["live", "serve", "--rpc", endpoint, "--once"])
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert code != 0
    assert FAKE_KEY not in combined
    assert "planted-secret" not in combined
    assert endpoint not in combined
    assert seen == {}
