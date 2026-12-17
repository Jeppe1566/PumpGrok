"""Foundation checkpoint: replay cycle and doctor rows (INV-C-12).

``pumpgrok run --mode paper --once --replay tests/fixtures/replay/smoke``
executes one replay cycle (fixture events read, the verdict ``JournalNote`` and the
sniper's order rows appended, exit 0) and ``pumpgrok doctor`` reports one line per subsystem:
``ok`` when the module resolves, ``warn ... not-yet-implemented`` for
subsystems whose owning phase has not landed, and ``warn ... (not served:
health.port=0, ...)`` for the served endpoints when no port is bound (no
network is attempted). Warnings never fail the report (exit 0).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from pumpgrok.cli import main
from pumpgrok.doctor import SUBSYSTEMS
from pumpgrok.ledger.store import LedgerStore

REPO_ROOT = Path(__file__).resolve().parents[2]
SMOKE = str(REPO_ROOT / "tests" / "fixtures" / "replay" / "smoke")


#: Subsystem lines: ``ok`` for a resolved module, or ``warn`` for one whose phase has not landed.
_SUBSYSTEM_OK = re.compile(r"ok    ([\w.]+) \(([\w.]+)\)")
_SUBSYSTEM_WARN = re.compile(r"warn  ([\w.]+) \(([\w.]+)\): not-yet-implemented")
#: Every other report line in its one documented shape. Anything outside these fails the report.
_REPORT_SHAPES = tuple(
    re.compile(shape)
    for shape in (
        r"info  mode=\S+ profile=\S+",
        r"info  bus depth=\d+ lanes=.+ sidecar=\S+ enabled=(True|False)",
        r"info  source \S+ status=(live|stale|resyncing|disconnected|unknown)",
        r"info  time-sync: read-only probe, offset not adjusted",
        r"info  clock-sync \((not NTP-synchronized; wall clock may drift"
        r"|unknown: timedatectl unavailable)\)",
        r"info  hermes-jobs: (store unreadable for profile .+|superseded enabled: .+)"
        r" \(cadence; event mode refused\)",
        r"ok    clock-sync \(NTP synchronized\)",
        r"ok    ONB-08 rpc=default \((no operator key; )?no (operator )?"
        r"endpoint choice recorded\)",
        r"ok    ONB-08 rpc=explicit endpoint=.+ \(operator-authenticated\)",
        r"ok    hermes-jobs: (no installed jobs found \(default profile\)"
        r"|\d+ installed, no superseded job enabled)",
        r"warn  /(healthz|metrics) \(not served: health\.port=0, only `run --serve` binds"
        r" a port\)",
        r"doctor: \d+ present, \d+ not-yet-implemented \(warnings\), exit [01]",
        r"fail  authority mode=unpinned \(.*\)",
        r"ok    authority mode=sshsig fingerprint=SHA256:[A-Za-z0-9+/=]+",
        r"warn  legacy operator\.key present at .+ \(not authority; remove after re-signing\)",
        r"info  grok-budget \S+ state=\S+",
        r"info  stages none|info  stage \S+ stage=\S+",
        r"info  kills none|info  kill \S+|warn  kills unreadable",
        r"info  signer attestation=\S+ source=settings",
        r"warn  source \S+ status=unknown",
    )
)


def _malformed_report_lines(report: str) -> list[str]:
    """Report lines in no documented shape, or naming a subsystem or module SUBSYSTEMS lacks."""
    modules = dict(SUBSYSTEMS)
    malformed: list[str] = []
    for line in report.splitlines():
        if not line.strip():
            continue
        subsystem = _SUBSYSTEM_OK.fullmatch(line) or _SUBSYSTEM_WARN.fullmatch(line)
        if subsystem is not None:
            if modules.get(subsystem.group(1)) != subsystem.group(2):
                malformed.append(line)
        elif not any(shape.fullmatch(line) for shape in _REPORT_SHAPES):
            malformed.append(line)
    return malformed


def test_once_skip_only_cycle_and_doctor_rows(tmp_path, monkeypatch, capsys) -> None:
    """INV-C-12: replay cycle exit 0; doctor rows ok, not-yet-implemented, or not-served."""
    monkeypatch.chdir(tmp_path)
    assert main(["run", "--mode", "paper", "--once", "--replay", SMOKE]) == 0
    out = capsys.readouterr().out
    assert "engine decision=buy" in out
    assert "trades filled=2 not_filled=1" in out

    ledger = LedgerStore(tmp_path / "var" / "replay" / "smoke" / "ledger.sqlite")
    try:
        kinds = [row["type"] for row in ledger.read(limit=None)]
    finally:
        ledger.close()
    assert "JournalNote" in kinds

    code = main(["doctor"])
    report = capsys.readouterr().out
    if any(line.startswith("fail  authority") for line in report.splitlines()):
        assert code == 1
    else:
        assert code == 0
    assert report.strip(), "doctor printed nothing"
    assert _malformed_report_lines(report) == []


@pytest.mark.parametrize(
    "line",
    [
        "ok   ledger broken",
        "ok    ledger (pumpgrok.ledger) extra",
        "ok    ledger (pumpgrok.core)",
        "warn  ledger (pumpgrok.ledger): broken",
    ],
)
def test_report_checker_rejects_malformed_lines(line: str) -> None:
    assert _malformed_report_lines(line) == [line]
