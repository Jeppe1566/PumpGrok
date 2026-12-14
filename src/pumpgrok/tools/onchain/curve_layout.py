"""Bonding-curve account decode over Solana RPC (STRUCT-002, B9, T-03-02-01).

Shared prefix: an 8-byte discriminator, five token-first little-endian u64
counters (virtual token, virtual quote, real token, real quote, supply) and a
one-byte completion flag. That 49-byte prefix was approved by human review
(LAYOUT_REVIEWED_BY).

Live pump.fun accounts share the prefix and are longer. Open curves are 206
bytes and completed curves are 151 bytes (pump-fun/pump-public-docs
``idl/pump.ts`` BondingCurve, confirmed with mainnet ``getAccountInfo``).
The trailer is not interpreted. The 166-byte layout has no reviewed source
and is refused. Any other size is refused.

On a 206-byte account the IDL quote mint sits at byte 83. Native SOL is the
all-zero pubkey. A non-SOL quote keeps its prefix fields and is marked
``native_sol_quote=False`` so SOL price math will not treat those units as
lamports. The reader's check that account lamports cover real quote reserves
stays: for SOL curves, lamports equal real quote plus creator fee, protocol
fee and rent, so the check passes; for a non-SOL quote the units are not in
this account and the check refuses.

RPC only: this module performs no HTTP reads outside the injected RPC
client and references no quote endpoint (R44, R46, R47).
"""

from __future__ import annotations

import base64
import struct
from decimal import Decimal
from enum import Enum
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from pumpgrok.core.errors import DataStale
from pumpgrok.core.units import lamports_to_sol, sol_to_lamports
from pumpgrok.tools._common import UNITS_PER_TOKEN

#: Token-first 49-byte layout: disc, virt_token, virt_sol, real_token,
#: real_sol, total_supply, completion flag. Token fields precede SOL fields.
_CURVE_STRUCT = struct.Struct("<8sQQQQQB")
CURVE_ACCOUNT_SIZE = _CURVE_STRUCT.size

#: Token-first 166-byte layout: disc, token_mint, counters (token-first),
#: completion flag, creator, amm_pool, reserved trailer.
_CURVE_STRUCT_166 = struct.Struct("<8s32sQQQQQB32s32s21s")
CURVE_ACCOUNT_SIZE_166 = _CURVE_STRUCT_166.size

#: Verified bonding-curve discriminator accepted by :func:`decode_curve_account`
#: (the real pump program value); the ASSUMED fixture marker is no longer accepted.
_REAL_DISCRIMINATOR = bytes.fromhex("17b7f83760d8ac60")
_BONDING_CURVE_DISCRIMINATOR = _REAL_DISCRIMINATOR
_EXTENDED_CURVE_ACCOUNT_SIZE = CURVE_ACCOUNT_SIZE_166

#: Live sizes that carry the verified 49-byte prefix. Trailers are not decoded.
CURVE_ACCOUNT_SIZE_206: Final[int] = 206
CURVE_ACCOUNT_SIZE_151: Final[int] = 151
#: Quote mint on the 206-byte IDL account (discriminator included). Native SOL
#: is the default pubkey, 32 zero bytes. Not consulted for 49- or 151-byte
#: accounts: the 49-byte layout has no mint, and the captured 151-byte trailer
#: is zeros.
_QUOTE_MINT_OFFSET: Final[int] = 83
_NATIVE_SOL_QUOTE: Final[bytes] = bytes(32)

#: Bonding-curve layout verification state (R65). VERIFIED for the token-first
#: prefix, set by the human reviewer named in ``LAYOUT_REVIEWED_BY``. The
#: 166-byte extended layout stays ASSUMED and is refused by
#: :func:`decode_curve_account`. Price admission does not read this status; it
#: is gated by the provenance gates (:func:`rpc_curve_price_allowed` and
#: :func:`paper_entry_price_allowed`).
LAYOUT_STATUS: Final[str] = "VERIFIED"
LAYOUT_REVIEWED_BY: Final[str] = "human:Ove"

#: Lamports of real SOL at which the curve is considered complete (catalog:
#: 85 SOL, the retired oracle ``src/monitor.py:30``). [ASSUMED] threshold.
COMPLETION_SOL_LAMPORTS = sol_to_lamports(Decimal(85))


class CurveDecodeError(ValueError):
    """The account bytes do not match the verified curve layout."""


class CurveState(BaseModel):
    """Decoded bonding-curve counters. Money is int; ratios stay Decimal."""

    model_config = ConfigDict(frozen=True)

    virtual_sol_reserves_lamports: int
    virtual_token_reserves_units: int
    real_sol_reserves_lamports: int
    real_token_reserves_units: int
    total_supply_units: int
    complete: bool
    # Excluded from model_dump so probe records keep the reviewed prefix shape.
    native_sol_quote: bool = Field(default=True, exclude=True)


def decode_curve_account(data: bytes) -> CurveState:
    """Decode the verified token-first prefix of a 49, 151, or 206 byte account.

    Raises :class:`CurveDecodeError` for the 166-byte layout (ASSUMED, refused),
    any other size, a bad discriminator, or a completion flag that is not 0 or
    1. An open curve with a zero virtual reserve or supply is refused because
    its price is undefined. A completed curve may have those counters zeroed.
    Callers map :class:`CurveDecodeError` to ``DataStale``.
    """
    _require_known_size(data)
    discriminator, vtok, vsol, rtok, rsol, supply, complete = _CURVE_STRUCT.unpack_from(data)
    _require_prefix(discriminator, complete)
    if complete == 0:
        _require_open_reserves(vsol, vtok, supply)
    return CurveState(
        virtual_sol_reserves_lamports=vsol,
        virtual_token_reserves_units=vtok,
        real_sol_reserves_lamports=rsol,
        real_token_reserves_units=rtok,
        total_supply_units=supply,
        complete=bool(complete),
        native_sol_quote=_native_sol_quote(data),
    )


def _require_known_size(data: bytes) -> None:
    """Accept the verified prefix length and the two live account sizes."""
    size = len(data)
    if size == _EXTENDED_CURVE_ACCOUNT_SIZE:
        raise CurveDecodeError(
            f"{_EXTENDED_CURVE_ACCOUNT_SIZE}-byte extended curve layout is ASSUMED; refused"
        )
    if size not in (CURVE_ACCOUNT_SIZE, CURVE_ACCOUNT_SIZE_151, CURVE_ACCOUNT_SIZE_206):
        raise CurveDecodeError(f"unsupported curve account size {size}")


def _require_prefix(discriminator: bytes, complete: int) -> None:
    """The discriminator and the completion flag are part of the verified prefix."""
    if discriminator != _BONDING_CURVE_DISCRIMINATOR:
        raise CurveDecodeError("invalid bonding curve discriminator")
    if complete not in (0, 1):
        raise CurveDecodeError(f"curve completion flag not boolean: {complete!r}")


def _require_open_reserves(vsol: int, vtok: int, supply: int) -> None:
    """An open curve with a zero virtual reserve or supply has no price."""
    for name, value in (("virtual_sol", vsol), ("virtual_token", vtok), ("supply", supply)):
        if value == 0:
            raise CurveDecodeError(f"curve reserve {name} is zero; price undefined")


def _native_sol_quote(data: bytes) -> bool:
    """True unless a 206-byte account names a non-default quote mint."""
    if len(data) != CURVE_ACCOUNT_SIZE_206:
        return True
    end = _QUOTE_MINT_OFFSET + len(_NATIVE_SOL_QUOTE)
    return data[_QUOTE_MINT_OFFSET:end] == _NATIVE_SOL_QUOTE


def decode_curve_account_base64(data: object) -> CurveState:
    """Decode the ``data`` field of a base64 ``getAccountInfo`` value.

    Accepts only the ``["<base64>", "base64"]`` pair form. The ``jsonParsed``
    object form carries no curve bytes and is rejected as malformed.
    """
    if not isinstance(data, list) or len(data) != 2 or data[1] != "base64":
        raise CurveDecodeError("curve account is not base64-encoded bytes")
    try:
        raw = base64.b64decode(data[0], validate=True)
    except (ValueError, TypeError) as exc:
        raise CurveDecodeError("curve account base64 is malformed") from exc
    return decode_curve_account(raw)


def encode_curve_fixture(
    *,
    virtual_sol_reserves_lamports: int,
    virtual_token_reserves_units: int,
    real_sol_reserves_lamports: int,
    real_token_reserves_units: int,
    total_supply_units: int,
    complete: bool,
    size: int = CURVE_ACCOUNT_SIZE,
    token_mint: bytes = b"",
) -> bytes:
    """Build token-first [ASSUMED]-layout bytes for tests. Never in production."""
    flag = 1 if complete else 0
    if size == CURVE_ACCOUNT_SIZE_166:
        return _CURVE_STRUCT_166.pack(
            _REAL_DISCRIMINATOR,
            bytes(token_mint).ljust(32, b"\x00")[:32],
            virtual_token_reserves_units,
            virtual_sol_reserves_lamports,
            real_token_reserves_units,
            real_sol_reserves_lamports,
            total_supply_units,
            flag,
            b"\x00" * 32,
            b"\x00" * 32,
            b"\x00" * 21,
        )
    return _CURVE_STRUCT.pack(
        _REAL_DISCRIMINATOR,
        virtual_token_reserves_units,
        virtual_sol_reserves_lamports,
        real_token_reserves_units,
        real_sol_reserves_lamports,
        total_supply_units,
        flag,
    )


def curve_price_sol_per_token(state: CurveState) -> Decimal:
    """SOL per token from virtual reserves (vendor ``price_from_reserves`` math).

    The ported float expression ``(vsol / 1e9) / (vtok / 1e6)`` is evaluated
    here in :class:`Decimal` at the wrapper boundary; the vendor module keeps
    its float form untouched (characterization pins). A non-SOL quote and a
    zero virtual-token reserve have no SOL price.
    """
    _require_sol_price(state)
    return lamports_to_sol(
        Decimal(state.virtual_sol_reserves_lamports)
        / Decimal(state.virtual_token_reserves_units)
        * Decimal(UNITS_PER_TOKEN)
    )


def curve_progress(state: CurveState) -> Decimal:
    """Completion ratio 0..1 from real SOL against the 85 SOL bar."""
    ratio = Decimal(state.real_sol_reserves_lamports) / Decimal(COMPLETION_SOL_LAMPORTS)
    return min(Decimal(1), max(Decimal(0), ratio))


def curve_market_cap_lamports(state: CurveState) -> int:
    """Market cap in lamports: virtual SOL scaled by supply over virtual tokens."""
    _require_sol_price(state)
    return (
        state.virtual_sol_reserves_lamports * state.total_supply_units
    ) // state.virtual_token_reserves_units


def _require_sol_price(state: CurveState) -> None:
    """Refuse a SOL price when the quote is not native SOL or the token side is zero."""
    if not state.native_sol_quote:
        raise DataStale("curve quote is not native SOL; price undefined")
    if state.virtual_token_reserves_units == 0:
        raise DataStale("curve reserve virtual_token is zero; price undefined")


class CurveProvenance(Enum):
    """Where a bonding-curve snapshot came from.

    Admission is decided by the gates below: :func:`rpc_curve_price_allowed`
    (strict, verified replay only), :func:`paper_entry_price_allowed` (the
    OD-04 paper-entry gate, which also admits live RPC reads) and
    :func:`paper_mark_price_allowed` (the paper-mark gate, which admits the
    same pairs for paper marks).
    """

    VERIFIED_REPLAY = "verified_replay"
    UNVERIFIED_FIXTURE = "unverified_fixture"
    LIVE_RPC = "live_rpc"
    UNKNOWN = "unknown"


#: The curve source label a verified replay read carries (replay/sources.py).
VERIFIED_REPLAY_SOURCE: Final[str] = "fixture"


def rpc_curve_price_allowed(*, curve_source: str, provenance: CurveProvenance) -> bool:
    """Admit an entry price only from verified replay provenance (fail closed).

    Every provenance other than ``VERIFIED_REPLAY`` is refused, including a
    non-replay snapshot whose source label reads ``fixture``. ``LAYOUT_STATUS``
    does not widen admission. This strict gate is unchanged by OD-04 and by
    the paper-mark decision: it still governs graduation and every caller
    that has not opted into one of the paper gates below.
    """
    return provenance is CurveProvenance.VERIFIED_REPLAY and curve_source == VERIFIED_REPLAY_SOURCE


def paper_entry_price_allowed(*, curve_source: str, provenance: CurveProvenance) -> bool:
    """Admit a PAPER entry price under the OD-04 probe-review decision.

    OD-04 was approved by the owner (human:Ove, 2026-12-01) for paper entries
    only: a live RPC read (``curve_source == "rpc"`` with ``LIVE_RPC``
    provenance) is admitted alongside the verified-replay pair, so the paper
    desk may enter positions from live curve reads. Every other combination
    fails closed, exactly as in :func:`rpc_curve_price_allowed`: a live
    provenance under any other source label, an unverified fixture, and
    ``UNKNOWN`` are all refused.

    Scope: this gate is consulted only on paper paths (the paper adapter's
    entry pipeline, its bound entry policy, the seat entry hook and the live
    price source). The live-money path never consults it — real-funds orders
    stay behind the nine-precondition live gate, human arm records and the
    desk-signer, none of which this decision touches.
    """
    if provenance is CurveProvenance.VERIFIED_REPLAY:
        return curve_source == VERIFIED_REPLAY_SOURCE
    return provenance is CurveProvenance.LIVE_RPC and curve_source == "rpc"


def paper_mark_price_allowed(*, curve_source: str, provenance: CurveProvenance) -> bool:
    """Admit a PAPER mark price under the owner's paper-mark decision.

    Approved by the owner (human:Ove, 2026-12-13) for paper marks only, as
    the mark-side analogue of OD-04: a live RPC read (``curve_source ==
    "rpc"`` with ``LIVE_RPC`` provenance) is admitted alongside the
    verified-replay pair, so positions the paper desk holds can be marked
    from the same live curve reads their entries used. The evidence was
    the desk's loss anatomy (2026-12-13): with marks gated to replay
    provenance, live positions were never marked, realised stop-loss exits
    averaged -45.3% against a configured 30% stop, and the risk engine
    refused every new buy while any position was held. Every other
    combination fails closed, exactly as in
    :func:`rpc_curve_price_allowed`: a live provenance under any other
    source label, an unverified fixture, and ``UNKNOWN`` are all refused.

    Scope: this gate is consulted only by the paper adapter's mark path.
    Provenance there is established by identity (the read must come from
    the source object the adapter's policy is bound to), never by the
    snapshot's label alone. Graduation keeps the strict gate, and the
    live-money path never consults this one — real-funds orders stay
    behind the nine-precondition live gate, human arm records and the
    desk-signer, none of which this decision touches.
    """
    if provenance is CurveProvenance.VERIFIED_REPLAY:
        return curve_source == VERIFIED_REPLAY_SOURCE
    return provenance is CurveProvenance.LIVE_RPC and curve_source == "rpc"
