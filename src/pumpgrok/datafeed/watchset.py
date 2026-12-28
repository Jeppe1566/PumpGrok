"""Bounded watch set: held mints are pinned, candidates rotate when the set is full.

Held mints are open positions (or pending orders) and are never dropped to make
room for a candidate. When a new candidate arrives at capacity, the stalest
candidate is rotated out -- migrated/dead candidates first -- and the new mint
is admitted. Overflow is counted only when every slot is held, so a continuous
serve keeps discovering launches without ever evicting a protected mint.

When a held pin needs a slot and the set is full of candidates, the newest candidate
is displaced and counted. A held pin is refused only when the held set alone is at
capacity; the refusal is counted and the set reports itself degraded.
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from dataclasses import dataclass

log = logging.getLogger(__name__)


def _check_mint(mint: object) -> str:
    if not isinstance(mint, str) or not mint.strip():
        raise ValueError("mint must be a nonempty string")
    return mint


@dataclass(slots=True)
class _Candidate:
    """One watched candidate: last-touch stamp and whether it is migrated/dead."""

    touch: int
    dead: bool = False


class WatchSet:
    def __init__(self, *, max_watched_mints: int) -> None:
        if type(max_watched_mints) is not int or max_watched_mints <= 0:
            raise ValueError("max_watched_mints must be a positive integer")
        self._capacity = max_watched_mints
        self._held: dict[str, None] = {}
        self._candidates: OrderedDict[str, _Candidate] = OrderedDict()
        self._overflow = 0
        self._displaced = 0
        self._rotated = 0
        self._refused_held = 0
        self._clock = 0
        self._last_evicted: str | None = None

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def held(self) -> tuple[str, ...]:
        return tuple(self._held)

    @property
    def candidates(self) -> tuple[str, ...]:
        return tuple(self._candidates)

    @property
    def overflow(self) -> int:
        """Candidate admissions refused because every slot was held."""
        return self._overflow

    @property
    def displaced(self) -> int:
        """Candidates evicted to make room for a held pin."""
        return self._displaced

    @property
    def rotated(self) -> int:
        """Candidates evicted so a newer launch could be admitted."""
        return self._rotated

    @property
    def last_evicted(self) -> str | None:
        """The mint most recently rotated or displaced out of the set."""
        return self._last_evicted

    @property
    def refused_held(self) -> int:
        """Held pins refused because the held set was already at capacity."""
        return self._refused_held

    @property
    def degraded(self) -> bool:
        return self._refused_held > 0

    def __contains__(self, mint: object) -> bool:
        return mint in self._held or mint in self._candidates

    def _total(self) -> int:
        return len(self._held) + len(self._candidates)

    def _stamp(self) -> int:
        self._clock += 1
        return self._clock

    def _drop_candidate(self, mint: str) -> None:
        self._candidates.pop(mint, None)
        self._last_evicted = mint

    def _rotation_victim(self) -> str | None:
        """Stalest rotatable candidate: dead/migrated first, then oldest touch.

        Held mints are absent from ``_candidates``, so they cannot be chosen.
        """
        if not self._candidates:
            return None
        dead = [mint for mint, meta in self._candidates.items() if meta.dead]
        pool = dead if dead else list(self._candidates)
        return min(pool, key=lambda mint: self._candidates[mint].touch)

    def admit_candidate(self, mint: str) -> bool:
        """Watch a candidate, rotating the stalest unprotected mint when full.

        Returns False and counts overflow only when every slot is held.
        """
        _check_mint(mint)
        self._last_evicted = None
        if mint in self._held:
            return True
        existing = self._candidates.get(mint)
        if existing is not None:
            existing.touch = self._stamp()
            self._candidates.move_to_end(mint)
            return True
        if self._total() >= self._capacity:
            victim = self._rotation_victim()
            if victim is None:
                self._overflow += 1
                log.info(
                    "watch set overflow at capacity %d; dropped launch %s (all slots held)",
                    self._capacity,
                    mint,
                )
                return False
            self._drop_candidate(victim)
            self._rotated += 1
            log.info(
                "watch set rotated mint %s out for launch %s (capacity %d, rotated %d)",
                victim,
                mint,
                self._capacity,
                self._rotated,
            )
        self._candidates[mint] = _Candidate(touch=self._stamp())
        return True

    def touch(self, mint: str) -> None:
        """Mark a watched candidate as recently active so it is not the stalest."""
        meta = self._candidates.get(mint)
        if meta is None:
            return
        meta.touch = self._stamp()
        self._candidates.move_to_end(mint)

    def mark_dead(self, mint: str) -> None:
        """Prefer this candidate for rotation (migrated or otherwise finished)."""
        meta = self._candidates.get(mint)
        if meta is not None:
            meta.dead = True

    def pin(self, mint: str) -> bool:
        """Hold a mint. Returns False and signals degraded when the held set is full."""
        _check_mint(mint)
        if mint in self._held:
            return True
        if len(self._held) >= self._capacity:
            self._refused_held += 1
            return False
        self._candidates.pop(mint, None)
        if self._total() >= self._capacity:
            newest = next(reversed(self._candidates))
            self._drop_candidate(newest)
            self._displaced += 1
        self._held[mint] = None
        return True

    def unpin(self, mint: str) -> None:
        """Demote a held mint back to a candidate when a slot remains, else drop it."""
        if mint not in self._held:
            return
        del self._held[mint]
        if mint not in self._candidates and self._total() < self._capacity:
            self._candidates[mint] = _Candidate(touch=self._stamp())

    def release(self, mint: str) -> None:
        """Stop watching a mint, held or candidate. Frees its slot."""
        self._held.pop(mint, None)
        self._candidates.pop(mint, None)
