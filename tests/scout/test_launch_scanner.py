"""Scout launch scanner. Mock RPC and a local trades file. No websocket."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "safety"))

import httpx
import pytest
from launch_doubles import CREATOR, MINT, load_scenario, scenario_response

from pumpgrok.cli import main
from pumpgrok.cli.scout_verb import _load_frames
from pumpgrok.config.settings import load_settings
from pumpgrok.ledger.export import DRY_RUN_TX
from pumpgrok.replay.clock import FixtureClock
from pumpgrok.scout.launch_scanner import (
    ScannedLead,
    parse_create,
    read_candidate_mints,
    scan_creates,
    scan_with_settings,
)
from pumpgrok.tools.onchain.rpc import RpcClient

START = 1469918176.385


def _frame(**overrides: object) -> dict[str, object]:
    frame: dict[str, object] = {
        "txType": "create",
        "mint": MINT,
        "signature": "sigCreate",
        "name": "Coin",
        "symbol": "CN",
    }
    frame.update(overrides)
    return frame


def test_parse_create_matches_the_portal_rule() -> None:
    assert parse_create(_frame()) is not None
    assert parse_create(_frame(name="")) is None
    assert parse_create(_frame(txType="migrate")) is None
    assert parse_create("nope") is None


def test_candidates_keep_paper_marks_only(tmp_path: Path) -> None:
    path = tmp_path / "trades.jsonl"
    rows = [
        {"type": "buy", "mint": MINT, "tx_hash": DRY_RUN_TX},
        {"type": "buy", "mint": CREATOR, "tx_hash": "real-signature"},
        "not-json",
        {"type": "buy", "mint": MINT, "tx_hash": DRY_RUN_TX},
    ]
    lines = [row if isinstance(row, str) else json.dumps(row) for row in rows]
    path.write_text("\n".join(lines), encoding="utf-8")
    assert read_candidate_mints(path, 5) == [MINT]
    assert read_candidate_mints(path, 1) == [MINT]
    assert read_candidate_mints(path, 0) == []
    assert read_candidate_mints(tmp_path / "missing.jsonl", 5) == []
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({"tx_hash": DRY_RUN_TX, "mint": 1}) + "\n", encoding="utf-8")
    assert read_candidate_mints(bad, 5) == []


async def test_scan_scores_a_portal_create_and_skips_enrichment() -> None:
    scenario = load_scenario("bundler_clear")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START))
    try:
        leads = await scan_creates([_frame(), _frame(txType="migrate")], rpc, max_leads=5)
    finally:
        await client.aclose()
    assert len(leads) == 1
    assert leads[0].cluster_status == "pass"
    assert leads[0].enrichment == "not_requested"


async def test_enrichment_failure_stays_on_the_lead() -> None:
    scenario = load_scenario("bundler_clear")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host != "rpc.invalid":
            return httpx.Response(500, json={"error": "down"})
        body = json.loads(request.content.decode("utf-8"))
        response = scenario_response(scenario, body["method"], body["params"])
        if response is None:
            raise AssertionError(body["method"])
        return response

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START))
    try:
        leads = await scan_creates(
            [_frame()],
            rpc,
            max_leads=1,
            rest_url="https://frontend-api.pump.fun",
            http_client=client,
        )
    finally:
        await client.aclose()
    assert leads[0].enrichment == "unavailable"
    assert leads[0].cluster_status == "pass"


def test_cli_discover_and_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    frames = tmp_path / "frames.jsonl"
    frames.write_text(json.dumps(_frame()) + "\n", encoding="utf-8")

    async def fake(_frames: object, _settings: object, *, max_leads: int) -> list[ScannedLead]:
        assert max_leads == 1
        return [ScannedLead(MINT, "sigCreate", "Coin", "CN", "pass", "clear", "not_requested")]

    monkeypatch.setattr("pumpgrok.cli.scout_verb.scan_with_settings", fake)
    monkeypatch.chdir(tmp_path)
    code = main(["scout", "discover", "--frames", str(frames), "--max-leads", "1"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["cluster_status"] == "pass"

    trades = tmp_path / "var"
    trades.mkdir()
    (trades / "trades.jsonl").write_text(
        json.dumps({"mint": MINT, "tx_hash": DRY_RUN_TX}) + "\n", encoding="utf-8"
    )
    code = main(["scout", "pipeline", "--candidates", "--limit", "5"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == [MINT]


async def test_bad_mint_and_zero_leads_are_closed() -> None:
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _request: httpx.Response(500)))
    rpc = RpcClient(["https://rpc.invalid"], client, FixtureClock(start=START))
    try:
        assert await scan_creates([_frame()], rpc, max_leads=0) == []
        leads = await scan_creates([_frame(mint="0" * 32)], rpc, max_leads=1)
    finally:
        await client.aclose()
    assert leads[0].cluster_status == "blind"


def test_torn_frame_lines_are_skipped(tmp_path: Path) -> None:
    path = tmp_path / "frames.jsonl"
    path.write_text("\nnot-json\n" + json.dumps(_frame()) + "\n", encoding="utf-8")
    loaded = _load_frames(path)
    assert len(loaded) == 1


async def test_scan_with_settings_on_no_frames() -> None:
    leads = await scan_with_settings([], load_settings(), max_leads=1)
    assert leads == []


def test_discover_without_frames_exits_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["scout", "discover"]) == 1
    assert main(["scout", "discover", "--frames", str(tmp_path / "missing.jsonl")]) == 1
    assert main(["scout", "pipeline"]) == 1
