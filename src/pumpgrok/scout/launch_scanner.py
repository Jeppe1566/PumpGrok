"""Launch scanner for ``pumpgrok scout discover`` and ``scout pipeline``.

Create frames follow the same acceptance rule as ``PortalFeed``: ``txType``
``create``, plus mint, signature, name and symbol. The launch window is the
reader from the bundler check, keyed by the frame's creation signature.
Pump.fun coin enrichment uses the configured REST client. DexScreener is
not called.

The verb does not open a websocket. The live PumpPortal subscription stays
on ``PortalFeed``. This scanner reads frames the caller already has.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from pumpgrok.config.settings import Settings
from pumpgrok.core.errors import DataStale
from pumpgrok.datafeed.curve_reader import CurveReadError, bonding_curve_address
from pumpgrok.ledger.export import DRY_RUN_TX
from pumpgrok.replay.clock import WallClock
from pumpgrok.replay.rng import make_rng
from pumpgrok.tools.onchain.launch_block import LaunchBlind, load_launch_window
from pumpgrok.tools.onchain.rpc import RpcClient
from pumpgrok.tools.safety.checks.bundler import assess_bundler
from pumpgrok.tools.social.client import fetch_coin

_MISSING = "missing"


@dataclass(frozen=True, slots=True)
class CreateLead:
    """One portal create the feed would admit."""

    mint: str
    signature: str
    name: str
    symbol: str


@dataclass(frozen=True, slots=True)
class ScannedLead:
    """A create plus the launch-window verdict. Enrichment may be absent."""

    mint: str
    signature: str
    name: str
    symbol: str
    cluster_status: str
    cluster_reason: str
    enrichment: str


def parse_create(frame: object) -> CreateLead | None:
    """Return a lead when ``frame`` is a portal create, else None.

    Matches ``PortalFeed`` create admission: txType create, and non-empty
    mint, signature, name and symbol. Anything else is ignored.
    """
    if not isinstance(frame, Mapping):
        return None
    if frame.get("txType") != "create":
        return None
    mint = _text(frame, "mint")
    signature = _text(frame, "signature")
    name = _text(frame, "name")
    symbol = _text(frame, "symbol")
    if mint is None or signature is None or name is None or symbol is None:
        return None
    return CreateLead(mint, signature, name, symbol)


def _text(frame: Mapping[str, Any], key: str) -> str | None:
    value = frame.get(key)
    if isinstance(value, str) and value.strip():
        return value
    return None


def read_candidate_mints(path: Path, limit: int) -> list[str]:
    """Mints from a vendor-shape trades file whose ``tx_hash`` is the paper marker.

    A missing file yields an empty list. Torn lines are skipped. Order is file
    order, and a mint is kept once.
    """
    if limit < 1 or not path.is_file():
        return []
    found: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        mint = _candidate_mint(raw)
        if mint is None or mint in seen:
            continue
        seen.add(mint)
        found.append(mint)
        if len(found) >= limit:
            break
    return found


def _candidate_mint(raw: str) -> str | None:
    try:
        row = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(row, dict) or row.get("tx_hash") != DRY_RUN_TX:
        return None
    mint = row.get("mint")
    if isinstance(mint, str) and mint.strip():
        return mint
    return None


async def scan_creates(
    frames: Iterable[object],
    rpc: RpcClient,
    *,
    max_leads: int,
    rest_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[ScannedLead]:
    """Score up to ``max_leads`` creates. Enrichment runs only when a client is passed."""
    if max_leads < 1:
        return []
    leads: list[ScannedLead] = []
    for frame in frames:
        parsed = parse_create(frame)
        if parsed is None:
            continue
        leads.append(await _score(parsed, rpc, rest_url=rest_url, http_client=http_client))
        if len(leads) >= max_leads:
            break
    return leads


async def _score(
    lead: CreateLead,
    rpc: RpcClient,
    *,
    rest_url: str | None,
    http_client: httpx.AsyncClient | None,
) -> ScannedLead:
    status, reason = await _cluster(lead, rpc)
    enrichment = await _enrich(lead.mint, rest_url, http_client)
    return ScannedLead(
        mint=lead.mint,
        signature=lead.signature,
        name=lead.name,
        symbol=lead.symbol,
        cluster_status=status,
        cluster_reason=reason,
        enrichment=enrichment,
    )


async def _cluster(lead: CreateLead, rpc: RpcClient) -> tuple[str, str]:
    try:
        curve = bonding_curve_address(lead.mint)
    except CurveReadError:
        return "blind", "mint is not a bonding-curve address"
    window = await load_launch_window(rpc, lead.mint, curve, creation_signature=lead.signature)
    if isinstance(window, LaunchBlind):
        return "blind", window.reason
    row = assess_bundler(window)
    return row.status, row.reason


async def _enrich(mint: str, rest_url: str | None, http_client: httpx.AsyncClient | None) -> str:
    """Pump.fun coin symbol, or a short reason enrichment was not used."""
    if rest_url is None or http_client is None:
        return "not_requested"
    try:
        coin = await fetch_coin(http_client, mint, base_url=rest_url)
    except DataStale:
        return "unavailable"
    symbol = coin.symbol or _MISSING
    name = coin.name or _MISSING
    return f"pump.fun {name} {symbol}"


async def scan_with_settings(
    frames: Iterable[object], settings: Settings, *, max_leads: int
) -> list[ScannedLead]:
    """Open one RPC client from settings, scan, and close it. The key stays in the header."""
    client = httpx.AsyncClient()
    rpc = RpcClient(
        list(settings.rpc.endpoints),
        client,
        WallClock(),
        make_rng(settings.replay.seed),
        api_key=settings.rpc.api_key,
    )
    try:
        return await scan_creates(
            frames,
            rpc,
            max_leads=max_leads,
            rest_url=settings.data.rest_url,
            http_client=client,
        )
    finally:
        await client.aclose()


def lead_json(lead: ScannedLead) -> str:
    """One JSON object, ASCII, no endpoints and no keys."""
    payload = {
        "mint": lead.mint,
        "signature": lead.signature,
        "name": lead.name,
        "symbol": lead.symbol,
        "cluster_status": lead.cluster_status,
        "cluster_reason": lead.cluster_reason,
        "enrichment": lead.enrichment,
    }
    return json.dumps(payload, ensure_ascii=True)
