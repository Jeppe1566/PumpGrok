"""Verified pump.fun bonding-curve read for CLI paper orders.

One ``getAccountInfo`` on the mint's bonding-curve address, over the configured
RPC client. The API key stays in the ``x-api-key`` header the client already
sends; this module never logs it, the endpoint, or the account bytes.

The account is admitted only when it is owned by the pump program, decodes
under the verified token-first prefix (49, 151, or 206 bytes), carries a
boolean completion flag, sits inside sanity bounds, and its lamport balance
covers the real quote reserves it claims. On a SOL-quoted curve those
lamports are the quote plus fees plus rent. A non-SOL quote keeps its units
in another account, so this check refuses it instead of pricing them as SOL.
Anything else fails closed. A successful read is not a send: the caller still
has to quote, simulate and place one paper order.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal

import httpx
from pydantic import SecretStr

from pumpgrok.core.units import sol_to_lamports
from pumpgrok.datafeed.events import CurveObservation, CurveTick
from pumpgrok.datafeed.price import LIVE_SOURCE, LivePriceSource
from pumpgrok.events.sources import SourceSupervisor
from pumpgrok.replay.clock import Clock, format_ts_utc
from pumpgrok.tools.onchain.curve_layout import (
    CurveDecodeError,
    decode_curve_account_base64,
)
from pumpgrok.tools.onchain.rpc import RpcClient

# The pump.fun program. Kept here so the CLI curve read does not import the logs feed.
PUMP_PROGRAM_ID = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"

_READ_FAILED = "curve read failed; no paper order was sent"
_MISSING = "curve account is missing; no paper order was sent"
_INCONSISTENT = "curve account is inconsistent; no paper order was sent"

# Above the ~85 SOL completion bar and the ~30 SOL virtual offset, so a live
# curve passes and a garbage counter fails closed.
_MAX_REAL_SOL = sol_to_lamports(Decimal(200))
_MAX_VIRTUAL_SOL = sol_to_lamports(Decimal(250))
_MAX_TOKEN_UNITS = 2_000_000_000_000_000

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_PDA_MARKER = b"ProgramDerivedAddress"
_CURVE_SEED = b"bonding-curve"

# ed25519 field, used only to reject program addresses that land on the curve.
_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P


class CurveReadError(Exception):
    """A curve read that must not price a paper order."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class VerifiedCurve:
    """One admitted bonding-curve account. Reserves are integer base units."""

    mint: str
    address: str
    virtual_sol_lamports: int
    virtual_token_units: int
    real_sol_lamports: int
    real_token_units: int
    supply_units: int
    complete: bool
    lamports: int
    slot: int | None


def bonding_curve_address(mint: str) -> str:
    """The pump bonding-curve address for ``mint`` (program-derived, off-curve)."""
    program = _b58decode(PUMP_PROGRAM_ID)
    seeds = [_CURVE_SEED, _b58decode(mint)]
    digest, _bump = _find_program_address(seeds, program)
    return _b58encode(digest)


async def fetch_verified_curve(
    *,
    endpoints: Sequence[str],
    api_key: SecretStr,
    clock: Clock,
    rng: random.Random,
    mint: str,
) -> VerifiedCurve:
    """Open one RPC client, read the curve, and close the client."""
    client = httpx.AsyncClient()
    try:
        rpc = RpcClient(list(endpoints), client, clock, rng, api_key=api_key)
        return await read_verified_curve(rpc, mint)
    finally:
        await client.aclose()


async def read_verified_curve(rpc: RpcClient, mint: str) -> VerifiedCurve:
    """Read and verify the bonding-curve account for ``mint``.

    Transport failures, a missing account, a bad owner, a bad layout, a
    sanity-bound breach, or lamports that do not cover the claimed real SOL
    all raise :class:`CurveReadError`. No order is sent from here.
    """
    address = bonding_curve_address(mint)
    try:
        result = await rpc.call(
            "getAccountInfo",
            [address, {"encoding": "base64", "commitment": "confirmed"}],
        )
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException as exc:
        raise CurveReadError("curve_unavailable", _READ_FAILED) from exc
    return _verify_result(result, mint=mint, address=address)


def admit_verified_curve(
    source: LivePriceSource,
    health: SourceSupervisor,
    reading: VerifiedCurve,
    clock: Clock,
) -> None:
    """Store ``reading`` on the live price source at ``clock``'s current time.

    The snapshot carries the ``rpc`` label the paper-entry gate admits. The
    caller still has to read ``source.curve`` and refuse a ``None`` result:
    a dropped or aged observation is not a price.
    """
    now = clock.now()
    health.note_frame(now)
    stamp = format_ts_utc(now)
    source.observe(
        CurveObservation(
            mint=reading.mint,
            ts_utc=stamp,
            s_lamports=reading.virtual_sol_lamports,
            t_units=reading.virtual_token_units,
            complete=reading.complete,
            source=LIVE_SOURCE,
        )
    )
    source.on_tick(
        CurveTick(
            mint=reading.mint,
            ts_utc=stamp,
            virtual_sol_reserves_lamports=reading.virtual_sol_lamports,
            virtual_token_reserves_units=reading.virtual_token_units,
            real_sol_reserves_lamports=reading.real_sol_lamports,
            real_token_reserves_units=reading.real_token_units,
            total_supply_units=reading.supply_units,
            complete=reading.complete,
            curve_source="rpc",
        )
    )


def _verify_result(result: object, *, mint: str, address: str) -> VerifiedCurve:
    if not isinstance(result, dict):
        raise CurveReadError("curve_unavailable", _READ_FAILED)
    value = result.get("value")
    if value is None:
        raise CurveReadError("curve_unavailable", _MISSING)
    if not isinstance(value, dict):
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    owner = value.get("owner")
    if owner != PUMP_PROGRAM_ID:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    if value.get("executable") is not False:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    lamports = value.get("lamports")
    if type(lamports) is not int or lamports <= 0:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    try:
        state = decode_curve_account_base64(value.get("data"))
    except CurveDecodeError as exc:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT) from exc
    _check_bounds(state.virtual_sol_reserves_lamports, state.real_sol_reserves_lamports, lamports)
    _check_tokens(
        state.virtual_token_reserves_units,
        state.real_token_reserves_units,
        state.total_supply_units,
    )
    slot = _slot_of(result.get("context"))
    return VerifiedCurve(
        mint=mint,
        address=address,
        virtual_sol_lamports=state.virtual_sol_reserves_lamports,
        virtual_token_units=state.virtual_token_reserves_units,
        real_sol_lamports=state.real_sol_reserves_lamports,
        real_token_units=state.real_token_reserves_units,
        supply_units=state.total_supply_units,
        complete=state.complete,
        lamports=lamports,
        slot=slot,
    )


def _check_bounds(virtual_sol: int, real_sol: int, lamports: int) -> None:
    """Refuse reserves the account balance or the sanity caps do not support."""
    if real_sol > lamports or virtual_sol < real_sol:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    if real_sol > _MAX_REAL_SOL or virtual_sol > _MAX_VIRTUAL_SOL:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)


def _check_tokens(virtual_token: int, real_token: int, supply: int) -> None:
    """Refuse token counters outside the curve's virtual-offset shape.

    Virtual token reserves include the protocol offset, so they can exceed
    the minted supply. Real reserves cannot exceed the virtual reserves.
    """
    if virtual_token < real_token:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    if (
        virtual_token > _MAX_TOKEN_UNITS
        or real_token > _MAX_TOKEN_UNITS
        or supply > _MAX_TOKEN_UNITS
    ):
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)


def _slot_of(context: object) -> int | None:
    if not isinstance(context, dict):
        return None
    slot = context.get("slot")
    if type(slot) is not int or slot < 0:
        return None
    return slot


def _b58decode(text: str) -> bytes:
    if not 32 <= len(text) <= 44 or any(char not in _B58 for char in text):
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    number = 0
    for char in text:
        number = number * 58 + _B58.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    pad = len(text) - len(text.lstrip("1"))
    raw = b"\x00" * pad + body
    if len(raw) != 32:
        raise CurveReadError("curve_inconsistent", _INCONSISTENT)
    return raw


def _b58encode(raw: bytes) -> str:
    number = int.from_bytes(raw, "big")
    chars: list[str] = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(_B58[rem])
    pad = 0
    for byte in raw:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + "".join(reversed(chars))


def _on_curve(point: bytes) -> bool:
    """True when ``point`` decompresses as an edwards25519 point."""
    if len(point) != 32:
        return False
    y_full = int.from_bytes(point, "little")
    parity = y_full >> 255
    y = y_full & ((1 << 255) - 1)
    if y >= _P:
        return False
    y2 = y * y % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x2 = u * pow(v, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if (x * x - x2) % _P != 0:
        return False
    return not (x == 0 and parity == 1)


def _find_program_address(seeds: list[bytes], program: bytes) -> tuple[bytes, int]:
    for bump in range(255, -1, -1):
        digest = hashlib.sha256(b"".join([*seeds, bytes([bump])]) + program + _PDA_MARKER).digest()
        if not _on_curve(digest):
            return digest, bump
    raise CurveReadError("curve_inconsistent", _INCONSISTENT)
