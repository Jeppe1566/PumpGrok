"""Ed25519 public-point decoder, stdlib only (RFC 8032 section 5.1.3).

Decode-only. It checks that a 32-octet compressed point is well formed and on
the curve: exact length, canonical y (y < p), curve membership (x recovered or
rejected), the sign-bit rule (x = 0 with the sign bit set is rejected), and small order:
a point with 8P equal to the identity (the eight torsion points, identity included) is
refused by a cofactor-8 check. ``verify_detached`` checks one signature with
scalar multiplication. This module does not create signatures and does not
generate keys.

INV-S-01 allows this module, and only this module, to refer to ``ed25519``.
"""

from __future__ import annotations

import hashlib

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_BASE = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_POINT_BYTES = 32
_Y_MASK = (1 << 255) - 1


def _encode(x: int, y: int) -> bytes:
    """Canonical RFC 8032 section 5.1.2 encoding of an affine point."""
    return ((y & _Y_MASK) | ((x & 1) << 255)).to_bytes(_POINT_BYTES, "little")


def _add(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    """Affine twisted Edwards addition for a = -1 (RFC 8032 section 5.1.4).

    The formulas are complete on Ed25519 (d is a non-square), so no case is special.
    """
    x1, y1 = p
    x2, y2 = q
    t = _D * x1 * x2 % _P * y1 % _P * y2 % _P
    x3 = (x1 * y2 + y1 * x2) * pow((1 + t) % _P, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow((1 - t) % _P, _P - 2, _P) % _P
    return x3, y3


def _has_small_order(x: int, y: int) -> bool:
    """True when 8 * (x, y) is the identity, i.e. the point has order dividing 8."""
    point = (x, y)
    for _ in range(3):
        point = _add(point, point)
    return point == (0, 1)


def decode_public_point(raw: bytes) -> bytes:
    """Validate a 32-octet Ed25519 point and return its canonical encoding.

    Raises ValueError on any failure. The message never contains the input.
    For every accepted input the returned bytes equal ``raw``.
    """
    if not isinstance(raw, bytes) or len(raw) != _POINT_BYTES:
        raise ValueError("Ed25519 point must be exactly 32 bytes")
    value = int.from_bytes(raw, "little")
    x_sign = value >> 255
    y = value & _Y_MASK
    if y >= _P:
        raise ValueError("Ed25519 point y-coordinate is not canonical")

    y_sq = y * y % _P
    u = (y_sq - 1) % _P
    v = (_D * y_sq + 1) % _P
    # Candidate root x = (u/v)^((p+3)/8), computed as u v^3 (u v^7)^((p-5)/8).
    x = u * pow(v, 3, _P) % _P * pow(u * pow(v, 7, _P) % _P, (_P - 5) // 8, _P) % _P
    v_x_sq = v * x * x % _P
    if v_x_sq == u:
        pass
    elif v_x_sq == (-u) % _P:
        x = x * _SQRT_M1 % _P
    else:
        raise ValueError("Ed25519 point is not on the curve")

    if x == 0 and x_sign == 1:
        raise ValueError("Ed25519 point has sign bit set with x = 0")
    if (x & 1) != x_sign:
        x = (_P - x) % _P
    if _has_small_order(x, y):
        raise ValueError("Ed25519 point has small order")
    return _encode(x, y)


def _decode_xy(raw: bytes) -> tuple[int, int]:
    """The affine point behind :func:`decode_public_point`, or ValueError."""
    decode_public_point(raw)
    value = int.from_bytes(raw, "little")
    y = value & _Y_MASK
    x_sign = value >> 255
    y_sq = y * y % _P
    u = (y_sq - 1) % _P
    v = (_D * y_sq + 1) % _P
    x = u * pow(v, 3, _P) % _P * pow(u * pow(v, 7, _P) % _P, (_P - 5) // 8, _P) % _P
    if v * x * x % _P == (-u) % _P:
        x = x * _SQRT_M1 % _P
    if (x & 1) != x_sign:
        x = (_P - x) % _P
    return x, y


def _extended(x: int, y: int) -> tuple[int, int, int, int]:
    return (x, y, 1, x * y % _P)


def _extended_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    """Extended twisted Edwards addition (a = -1). Inversions happen once, at the end."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * (2 * _D % _P) * t2 % _P
    d = z1 * 2 * z2 % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scale(point: tuple[int, int], scalar: int) -> tuple[int, int]:
    """Double-and-add in extended coordinates. The scalar is reduced by the caller."""
    acc = (0, 1, 1, 0)
    addend = _extended(*point)
    value = scalar
    while value:
        if value & 1:
            acc = _extended_add(acc, addend)
        addend = _extended_add(addend, addend)
        value >>= 1
    _x, _y, z, _t = acc
    inv = pow(z, _P - 2, _P)
    return (acc[0] * inv % _P, acc[1] * inv % _P)


def verify_detached(public: bytes, signature: bytes, message: bytes) -> bool:
    """True when ``signature`` is an RFC 8032 Ed25519 signature of ``message`` by ``public``."""
    if len(public) != _POINT_BYTES or len(signature) != 64:
        return False
    scalar = int.from_bytes(signature[32:], "little")
    if scalar >= _L:
        return False
    try:
        point_r = _decode_xy(signature[:32])
        point_a = _decode_xy(public)
    except ValueError:
        return False
    digest = hashlib.sha512(signature[:32] + public + message).digest()
    challenge = int.from_bytes(digest, "little") % _L
    left = _scale(_BASE, scalar)
    right = _add(point_r, _scale(point_a, challenge))
    return left == right
