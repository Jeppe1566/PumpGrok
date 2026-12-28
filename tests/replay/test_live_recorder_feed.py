"""Raw feed recording can be skipped or bounded without touching curve ticks."""

from __future__ import annotations

from pathlib import Path

import pytest

from pumpgrok.datafeed.events import CurveObservation
from pumpgrok.replay.clock import FixtureClock
from pumpgrok.replay.fixtures import EVENTS_NAME, read_jsonl
from pumpgrok.replay.live_recorder import FEED_NAME, LiveRecorder


def _observation(clock: FixtureClock) -> CurveObservation:
    return CurveObservation(
        mint="MintAAAA1111111111111111111111111111111111",
        ts_utc=clock.utc_iso(),
        s_lamports=42_000_000_000,
        t_units=764_608_076_000_000,
        complete=False,
        source="fixture-rpc",
    )


def test_disabled_feed_recording_still_writes_curve_ticks(tmp_path: Path) -> None:
    clock = FixtureClock(1_767_225_600.0)
    recorder = LiveRecorder(tmp_path, clock=clock, record_feed=False)
    recorder.record_frame({"stream": "logs", "payload": {"ok": True}})
    recorder.record(_observation(clock))
    assert not (tmp_path / FEED_NAME).exists()
    assert (tmp_path / EVENTS_NAME).is_file()
    assert len(read_jsonl(tmp_path / EVENTS_NAME)) == 1


def test_configure_feed_can_disable_recording_after_construction(tmp_path: Path) -> None:
    clock = FixtureClock(1_767_225_600.0)
    recorder = LiveRecorder(tmp_path, clock=clock)
    recorder.configure_feed(record_feed=False)
    recorder.record_frame({"stream": "logs", "payload": {"n": 1}})
    recorder.record(_observation(clock))
    assert not (tmp_path / FEED_NAME).exists()
    assert (tmp_path / EVENTS_NAME).is_file()


def test_feed_max_bytes_keeps_the_newest_complete_frames(tmp_path: Path) -> None:
    clock = FixtureClock(1_767_225_600.0)
    recorder = LiveRecorder(tmp_path, clock=clock, feed_max_bytes=180)
    for index in range(12):
        recorder.record_frame({"stream": "logs", "payload": {"n": index, "pad": "x" * 20}})
    path = tmp_path / FEED_NAME
    data = path.read_bytes()
    assert len(data) <= 180
    rows = read_jsonl(path)
    assert rows
    assert rows[-1]["payload"]["n"] == 11
    assert rows[0]["payload"]["n"] > 0


def test_feed_max_bytes_must_be_positive(tmp_path: Path) -> None:
    clock = FixtureClock(1_767_225_600.0)
    with pytest.raises(ValueError, match="feed_max_bytes"):
        LiveRecorder(tmp_path, clock=clock, feed_max_bytes=0)
