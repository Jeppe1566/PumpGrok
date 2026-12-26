"""Forbidden key names abort startup (INV-C-08).

Any env var or TOML key whose name contains ``PRIVATE_KEY``,
``SECRET_KEY``, ``SEED``, ``MNEMONIC``, ``PHANTOM``, ``WALLET_SECRET``
or ``KEYPAIR`` aborts startup with exit 1 naming the key; the value is
never printed. Exact-name exemptions: ``PUMPGROK_REPLAY__SEED``,
``SAND_BOX_USER_DATA_DRIVE_SEEDED_FROM_SNAPSHOT``, and
``SAND_BOX_USER_DATA_DRIVE_SEED_SNAPSHOT_CREATED_AT_MS``.
"""

from __future__ import annotations

import os

import pytest

from pumpgrok.cli import main
from pumpgrok.config.settings import EXEMPT_ENV_NAMES, ConfigError, load_settings

SANDBOX_EXEMPT_NAMES = (
    "SAND_BOX_USER_DATA_DRIVE_SEEDED_FROM_SNAPSHOT",
    "SAND_BOX_USER_DATA_DRIVE_SEED_SNAPSHOT_CREATED_AT_MS",
)
NEAR_MISS_NAMES = (
    "SAND_BOX_SEED_PHRASE",
    "SAND_BOX_USER_DATA_DRIVE_SEED",
    "WALLET_SEED",
)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        upper = name.upper()
        if upper.startswith("PUMPGROK_") or upper in EXEMPT_ENV_NAMES:
            monkeypatch.delenv(name, raising=False)


NAMES = [
    "PRIVATE_KEY",
    "WALLET_PRIVATE_KEY",
    "SOLANA_SECRET_KEY",
    "MY_SEED_BACKUP",
    "PUMPGROK_MNEMONIC",
    "PHANTOM_AUTH",
    "PUMPGROK_WALLET_SECRET",  # pragma: allowlist secret: forbidden env-name fixture
    "PUMPGROK_KEYPAIR_PATH",  # pragma: allowlist secret: forbidden env-name fixture
    "DEPLOYER_KEYPAIR",
]


@pytest.mark.parametrize("name", NAMES)
def test_forbidden_key_names_abort_startup(
    clean_env: None, monkeypatch: pytest.MonkeyPatch, capsys, name: str
) -> None:
    """INV-C-08: forbidden names abort startup naming the key, hiding the value."""
    planted = "PLANTED-VALUE-9f3k7z-no-echo"  # pragma: allowlist secret: planted no-echo value
    monkeypatch.setenv(name, planted)
    with pytest.raises(ConfigError) as excinfo:
        load_settings()
    message = str(excinfo.value)
    assert name in message
    assert planted not in message

    code = main(["run", "--mode", "paper", "--once", "--replay", "tests/fixtures/replay/smoke"])
    assert code == 1
    err = capsys.readouterr().err
    assert name in err
    assert planted not in err


def test_replay_seed_stays_exempt(clean_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """INV-C-08: PUMPGROK_REPLAY__SEED remains an exact-name exemption."""
    monkeypatch.setenv("PUMPGROK_REPLAY__SEED", "7")
    assert load_settings().replay.seed == 7


def test_exempt_env_names_are_exact() -> None:
    """INV-C-08: exemptions are the three exact names, with no prefix match."""
    assert frozenset({"PUMPGROK_REPLAY__SEED", *SANDBOX_EXEMPT_NAMES}) == EXEMPT_ENV_NAMES


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SAND_BOX_USER_DATA_DRIVE_SEEDED_FROM_SNAPSHOT", "1"),
        ("SAND_BOX_USER_DATA_DRIVE_SEED_SNAPSHOT_CREATED_AT_MS", "1734960000000"),
    ],
)
def test_sandbox_snapshot_seed_names_stay_exempt(
    clean_env: None, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    """INV-C-08: the two hosting-platform snapshot names are accepted."""
    monkeypatch.setenv(name, value)
    load_settings()
    assert main(["doctor"]) == 0


@pytest.mark.parametrize("name", SANDBOX_EXEMPT_NAMES)
def test_sandbox_snapshot_seed_values_are_never_printed(
    clean_env: None, monkeypatch: pytest.MonkeyPatch, capsys, name: str
) -> None:
    """INV-C-08: accepted sandbox names never echo their values."""
    planted = "PLANTED-VALUE-9f3k7z-no-echo"  # pragma: allowlist secret: planted no-echo value
    monkeypatch.setenv(name, planted)
    load_settings()
    code = main(["doctor"])
    captured = capsys.readouterr()
    assert code == 0
    assert planted not in captured.out
    assert planted not in captured.err


@pytest.mark.parametrize("name", NEAR_MISS_NAMES)
def test_near_miss_seed_names_still_refused(
    clean_env: None, monkeypatch: pytest.MonkeyPatch, capsys, name: str
) -> None:
    """INV-C-08: names close to the sandbox exemptions stay refused."""
    planted = "PLANTED-VALUE-9f3k7z-no-echo"  # pragma: allowlist secret: planted no-echo value
    monkeypatch.setenv(name, planted)
    with pytest.raises(ConfigError) as excinfo:
        load_settings()
    message = str(excinfo.value)
    assert name in message
    assert planted not in message

    code = main(["doctor"])
    assert code == 1
    err = capsys.readouterr().err
    assert name in err
    assert planted not in err
