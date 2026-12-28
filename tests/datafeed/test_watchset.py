"""Watch set admission: held pins are never dropped; full candidate sets rotate."""

from __future__ import annotations

import pytest

from pumpgrok.datafeed.watchset import WatchSet


def test_pins_within_capacity_are_held_and_not_degraded() -> None:
    watch = WatchSet(max_watched_mints=3)
    assert watch.pin("H1") is True
    assert watch.pin("H2") is True
    assert watch.held == ("H1", "H2")
    assert watch.degraded is False
    assert "H1" in watch


def test_candidates_rotate_the_stalest_mint_when_the_set_is_full() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.admit_candidate("C1") is True
    assert watch.admit_candidate("C2") is True
    assert watch.admit_candidate("C3") is True
    assert watch.admit_candidate("C4") is True
    assert watch.candidates == ("C3", "C4")
    assert "C1" not in watch
    assert "C2" not in watch
    assert watch.overflow == 0
    assert watch.rotated == 2
    assert watch.displaced == 0
    assert watch.degraded is False


def test_overflow_is_counted_only_when_every_slot_is_held() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.pin("H1") is True
    assert watch.pin("H2") is True
    assert watch.admit_candidate("C1") is False
    assert watch.admit_candidate("C2") is False
    assert watch.held == ("H1", "H2")
    assert watch.candidates == ()
    assert watch.overflow == 2
    assert watch.rotated == 0
    assert watch.degraded is False


def test_readmitting_a_watched_candidate_is_idempotent_not_overflow() -> None:
    watch = WatchSet(max_watched_mints=1)
    assert watch.admit_candidate("C1") is True
    assert watch.admit_candidate("C1") is True
    assert watch.candidates == ("C1",)
    assert watch.overflow == 0


def test_held_pin_displaces_the_newest_candidate_and_keeps_every_position() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.admit_candidate("C1") is True
    assert watch.admit_candidate("C2") is True
    assert watch.pin("H1") is True
    assert watch.held == ("H1",)
    assert watch.candidates == ("C1",)
    assert watch.displaced == 1
    assert watch.degraded is False


def test_pinning_an_existing_candidate_promotes_it_without_growing_the_set() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.admit_candidate("C1") is True
    assert watch.admit_candidate("C2") is True
    assert watch.pin("C1") is True
    assert watch.held == ("C1",)
    assert watch.candidates == ("C2",)
    assert watch.displaced == 0
    assert watch.overflow == 0


def test_held_capacity_refuses_impossible_admission_and_signals_degraded() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.pin("H1") is True
    assert watch.pin("H2") is True
    assert watch.pin("H3") is False
    assert watch.held == ("H1", "H2")
    assert "H3" not in watch
    assert watch.refused_held == 1
    assert watch.degraded is True


def test_release_frees_the_slot_and_never_evicts_held_coverage() -> None:
    watch = WatchSet(max_watched_mints=2)
    assert watch.pin("H1") is True
    assert watch.pin("H2") is True
    assert watch.admit_candidate("C1") is False
    assert watch.held == ("H1", "H2")
    watch.release("H1")
    assert "H1" not in watch
    assert watch.held == ("H2",)
    assert watch.pin("H3") is True


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "2"])
def test_capacity_must_be_a_positive_integer(bad: object) -> None:
    with pytest.raises(ValueError):
        WatchSet(max_watched_mints=bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", ["", "   "])
def test_blank_mint_is_rejected(bad: str) -> None:
    watch = WatchSet(max_watched_mints=2)
    with pytest.raises(ValueError):
        watch.pin(bad)
    with pytest.raises(ValueError):
        watch.admit_candidate(bad)
