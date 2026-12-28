"""scout discover and scout pipeline. Read-only. No orders.

``discover`` scores portal create frames from a JSONL file. ``pipeline
--candidates`` reads the paper trades file the ledger export writes. Neither
verb opens a websocket and neither places an order.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from pumpgrok.cli.codes import EXIT_CONFIG, EXIT_OK
from pumpgrok.cli.errors import _say
from pumpgrok.config.settings import Settings
from pumpgrok.scout.launch_scanner import lead_json, read_candidate_mints, scan_with_settings

_TRADES = Path("var") / "trades.jsonl"


def scout_verb(args: argparse.Namespace, settings: Settings) -> int:
    """Dispatch ``scout discover`` and ``scout pipeline``."""
    if args.cmd == "discover":
        return _discover(args, settings)
    if args.cmd == "pipeline":
        return _pipeline(args)
    return _refuse(f"unknown scout command {args.cmd}")


def _refuse(message: str) -> int:
    _say(sys.stdout, json.dumps({"ok": False, "code": "usage", "message": message}))
    _say(sys.stderr, message)
    return EXIT_CONFIG


def _discover(args: argparse.Namespace, settings: Settings) -> int:
    frames_path = getattr(args, "frames", None)
    if not frames_path:
        return _refuse("scout discover needs --frames <jsonl of portal create frames>")
    path = Path(frames_path)
    if not path.is_file():
        return _refuse("scout discover: frame file is missing")
    leads = asyncio.run(scan_with_settings(_load_frames(path), settings, max_leads=args.max_leads))
    for lead in leads:
        _say(sys.stdout, lead_json(lead))
    return EXIT_OK


def _pipeline(args: argparse.Namespace) -> int:
    if not args.candidates:
        return _refuse("scout pipeline needs --candidates")
    mints = read_candidate_mints(_TRADES, args.limit)
    _say(sys.stdout, json.dumps({"candidates": mints}))
    return EXIT_OK


def _load_frames(path: Path) -> list[object]:
    frames: list[object] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            frames.append(json.loads(raw))
        except ValueError:
            continue
    return frames
