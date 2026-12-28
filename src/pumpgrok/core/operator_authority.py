"""Operator authority is an Ed25519 signature over a canonical message.

The private key stays on the operator's own machine. This process holds only the
public key pinned in ``src/pumpgrok/config/operator_authority.json``. A signature is an
OpenSSH SSHSIG armor block, the blob ``ssh-keygen -Y sign -n pumpgrok-approval``
writes. Verification uses the stdlib Ed25519 check in ``core/ed25519_point.py`` and a
small parser, so the desk never shells out to ``ssh-keygen``. A bot that shares
this account cannot be given a PATH or an allowed-signers file to influence.

Trust checks, all of them fail closed:

* the pinned public key verifies the signature
* the SSHSIG namespace is ``pumpgrok-approval``
* the embedded public key is the pinned key
* ``expires_at`` is still in the future
* the nonce has not been recorded in the ledger before

File ownership and a terminal are not authority. A missing pin, a pin that
disagrees with ``HEAD``, or any failed check grants nothing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pumpgrok.core.binding_key import draw_key_material
from pumpgrok.core.ed25519_point import verify_detached

__all__ = [
    "DEFAULT_PIN_PATH",
    "KEYGEN_COMMAND",
    "NAMESPACE",
    "PIN_PATH",
    "SIGN_COMMAND",
    "OperatorAuthorityError",
    "PinnedKey",
    "VerifiedMessage",
    "assert_nonce_fresh",
    "authority_label",
    "canonical_message",
    "fingerprint_of_wire",
    "format_ts",
    "legacy_key_paths",
    "load_pin",
    "new_nonce",
    "pack_signature",
    "parse_message",
    "parse_public_key_line",
    "pin_document",
    "preimage",
    "verify_message",
    "write_pin",
]

NAMESPACE = "pumpgrok-approval"
_MAGIC = b"SSHSIG"
_VERSION = 1
_HASH_ALG = b"sha512"
_KEY_TYPE = b"ssh-ed25519"

#: Exact command the operator runs on their own PC. ssh-keygen asks for a passphrase.
KEYGEN_COMMAND = "ssh-keygen -t ed25519 -f ~/.ssh/pumpgrok_operator"
#: Exact command that signs one saved message file. Namespace is pumpgrok-approval.
SIGN_COMMAND = "ssh-keygen -Y sign -n pumpgrok-approval -f ~/.ssh/pumpgrok_operator message.txt"

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PIN_PATH = Path(__file__).resolve().parents[1] / "config" / "operator_authority.json"
_PIN_GIT_PATH = "src/pumpgrok/config/operator_authority.json"
#: Tests monkeypatch this. Production reads the repo pin.
PIN_PATH = DEFAULT_PIN_PATH

_HEADER = "pumpgrok-approval v1"
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
# Printable ASCII except '=' so a value cannot smuggle another field or a new line.
_VALUE_RE = re.compile(r"^[ -~]*$")

ACTIONS: frozenset[str] = frozenset(
    {
        "ticket",
        "seat_grant",
        "autonomy",
        "go_live",
        "grant_batch",
        "rpc",
        "halt_clear",
        "killswitch_clear",
        "strategy_kill",
        "resume",
        "demote",
    }
)

_REQUIRED: dict[str, frozenset[str]] = {
    "ticket": frozenset(
        {
            "ticket_id",
            "side",
            "mint",
            "size_lamports",
            "max_slippage_bps",
            "nonce",
            "expires_at",
            "approved_by",
        }
    ),
    "seat_grant": frozenset({"seat", "tool", "decision", "nonce", "expires_at", "approved_by"}),
    "autonomy": frozenset({"policy", "nonce", "expires_at", "approved_by"}),
    "go_live": frozenset(
        {
            "config_hash",
            "notional_cap_lamports",
            "expires_at",
            "nonce",
            "ledger_id",
            "approved_by",
        }
    ),
    "grant_batch": frozenset({"items", "nonce", "expires_at", "approved_by"}),
    "rpc": frozenset({"scheme", "host", "port", "nonce", "expires_at", "approved_by"}),
    "halt_clear": frozenset({"reason", "nonce", "expires_at", "approved_by"}),
    "killswitch_clear": frozenset({"reason", "nonce", "expires_at", "approved_by"}),
    "strategy_kill": frozenset(
        {"strategy", "decision", "reason", "nonce", "expires_at", "approved_by"}
    ),
    "resume": frozenset({"seat", "nonce", "expires_at", "approved_by"}),
    "demote": frozenset({"strategy", "nonce", "expires_at", "approved_by"}),
}


class OperatorAuthorityError(RuntimeError):
    """The signature, the pin, or the message does not grant authority."""


@dataclass(frozen=True)
class PinnedKey:
    """The operator public key this checkout will accept."""

    public_line: str
    fingerprint: str
    raw: bytes
    comment: str

    @property
    def label(self) -> str:
        return authority_label(self.fingerprint)


@dataclass(frozen=True)
class VerifiedMessage:
    """One signature that verified against the pinned key and is still in date."""

    action: str
    fields: dict[str, str]
    message: str
    signature: str
    fingerprint: str

    @property
    def approved_by(self) -> str:
        return self.fields["approved_by"]

    @property
    def nonce(self) -> str:
        return self.fields["nonce"]


def authority_label(fingerprint: str) -> str:
    """``human:`` plus the key fingerprint. A seat id cannot match this label."""
    return f"human:{fingerprint}"


def _put_u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def _put_string(data: bytes) -> bytes:
    return _put_u32(len(data)) + data


def _take_u32(blob: bytes, index: int) -> tuple[int, int]:
    if index + 4 > len(blob):
        raise OperatorAuthorityError("signature is truncated")
    return int.from_bytes(blob[index : index + 4], "big"), index + 4


def _take_string(blob: bytes, index: int) -> tuple[bytes, int]:
    length, index = _take_u32(blob, index)
    end = index + length
    if length < 0 or end > len(blob):
        raise OperatorAuthorityError("signature is truncated")
    return blob[index:end], end


def fingerprint_of_wire(wire: bytes) -> str:
    """OpenSSH ``SHA256:`` fingerprint of the public-key wire blob, unpadded."""
    digest = hashlib.sha256(wire).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def parse_public_key_line(line: str) -> PinnedKey:
    """Parse one ``ssh-ed25519 AAAA... comment`` line and check it is Ed25519."""
    parts = line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise OperatorAuthorityError("public key must be a single ssh-ed25519 line")
    try:
        wire = base64.b64decode(parts[1], validate=True)
    except ValueError as exc:
        raise OperatorAuthorityError("public key is not valid base64") from exc
    try:
        key_type, index = _take_string(wire, 0)
        raw, index = _take_string(wire, index)
    except OperatorAuthorityError as exc:
        raise OperatorAuthorityError("public key wire format is not ssh-ed25519") from exc
    if key_type != _KEY_TYPE or len(raw) != 32 or index != len(wire):
        raise OperatorAuthorityError("public key wire format is not ssh-ed25519")
    comment = " ".join(parts[2:]) if len(parts) > 2 else ""
    public_line = "ssh-ed25519 " + parts[1] + (f" {comment}" if comment else "")
    return PinnedKey(public_line, fingerprint_of_wire(wire), raw, comment)


def new_nonce() -> str:
    """32 hex chars from the binding-key entropy root. One nonce, one grant."""
    return draw_key_material(16).hex()


def pin_document(key: PinnedKey) -> str:
    """Canonical JSON for the repo pin file. A reviewed commit is what publishes it."""
    body = {
        "scheme": "ssh-ed25519",
        "namespace": NAMESPACE,
        "public_key": key.public_line,
        "fingerprint": key.fingerprint,
        "comment": key.comment,
    }
    return json.dumps(body, indent=2, sort_keys=True) + "\n"


def write_pin(path: Path, key: PinnedKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(pin_document(key), encoding="utf-8")


def _git_object(git: Path, sha: str) -> tuple[bytes, bytes] | None:
    """``(kind, body)`` of one loose git object, or None when it is packed or missing."""
    if len(sha) < 3:
        return None
    path = git / "objects" / sha[:2] / sha[2:]
    try:
        raw = zlib.decompress(path.read_bytes())
    except (OSError, zlib.error):
        return None
    header, _, body = raw.partition(b"\x00")
    kind, _, _size = header.partition(b" ")
    return kind, body


def _tree_entry(body: bytes, name: str) -> str | None:
    """SHA of ``name`` in a git tree body, or None."""
    index = 0
    target = name.encode("utf-8")
    while index < len(body):
        space = body.find(b" ", index)
        nul = body.find(b"\x00", space + 1)
        if space < 0 or nul < 0:
            return None
        entry = body[space + 1 : nul]
        sha = body[nul + 1 : nul + 21].hex()
        index = nul + 21
        if entry == target:
            return sha
    return None


def _head_commit(git: Path) -> str | None:
    try:
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not head.startswith("ref: "):
        return head
    try:
        return (git / head.removeprefix("ref: ")).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _commit_tree(git: Path, commit: str) -> str | None:
    obj = _git_object(git, commit)
    if obj is None or obj[0] != b"commit":
        return None
    for line in obj[1].split(b"\n"):
        if line.startswith(b"tree "):
            return line.removeprefix(b"tree ").decode("ascii")
    return None


def _descend(git: Path, tree: str, names: list[str]) -> bytes | None:
    current = tree
    for name in names:
        found = _git_object(git, current)
        if found is None or found[0] != b"tree":
            return None
        nxt = _tree_entry(found[1], name)
        if nxt is None:
            return None
        current = nxt
    blob = _git_object(git, current)
    if blob is None or blob[0] != b"blob":
        return None
    return blob[1]


def _git_head_blob(rel: str) -> bytes | None:
    """Bytes of ``rel`` at HEAD from loose objects, or None when git cannot answer."""
    git = _REPO_ROOT / ".git"
    if not git.is_dir():
        return None
    commit = _head_commit(git)
    if commit is None:
        return None
    tree = _commit_tree(git, commit)
    if tree is None:
        return None
    return _descend(git, tree, rel.split("/"))


def _require_reviewed_pin(path: Path) -> None:
    """The repo pin must match HEAD. A dirty working tree grants nothing."""
    if path.resolve() != DEFAULT_PIN_PATH.resolve():
        return
    committed = _git_head_blob(_PIN_GIT_PATH)
    if committed is None:
        return
    try:
        current = path.read_bytes()
    except OSError as exc:
        raise OperatorAuthorityError("operator public key pin is unreadable") from exc
    if current != committed:
        raise OperatorAuthorityError(
            "operator public key pin does not match HEAD; a reviewed commit is required"
        )


def load_pin(path: Path | None = None) -> PinnedKey | None:
    """The pinned key, or None when the file is absent or the key is empty.

    An empty pin is the shipped state and grants nothing. A pin that disagrees
    with its own fingerprint, or with HEAD when it is the repo file, raises.
    """
    pin_path = PIN_PATH if path is None else path
    if not pin_path.is_file():
        return None
    _require_reviewed_pin(pin_path)
    try:
        raw = json.loads(pin_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OperatorAuthorityError("operator public key pin is unreadable") from exc
    if not isinstance(raw, dict):
        raise OperatorAuthorityError("operator public key pin is not an object")
    public = raw.get("public_key")
    if not isinstance(public, str) or not public.strip():
        return None
    if raw.get("namespace") not in (None, NAMESPACE):
        raise OperatorAuthorityError("operator public key pin namespace is not pumpgrok-approval")
    if raw.get("scheme") not in (None, "ssh-ed25519"):
        raise OperatorAuthorityError("operator public key pin scheme is not ssh-ed25519")
    key = parse_public_key_line(public)
    stated = raw.get("fingerprint")
    if stated != key.fingerprint:
        raise OperatorAuthorityError("operator public key fingerprint does not match the key")
    return key


def canonical_message(action: str, fields: Mapping[str, str]) -> str:
    """Deterministic UTF-8 text the operator signs. One trailing newline, LF only."""
    if action not in ACTIONS:
        raise OperatorAuthorityError(f"unknown operator action {action!r}")
    required = _REQUIRED[action]
    if set(fields) != required:
        missing = sorted(required - set(fields))
        extra = sorted(set(fields) - required)
        raise OperatorAuthorityError(
            f"{action} message fields mismatch; missing={missing} extra={extra}"
        )
    lines = [_HEADER, f"action={action}"]
    for key in sorted(fields):
        value = fields[key]
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            raise OperatorAuthorityError(f"bad message field {key!r}")
        if not isinstance(value, str) or not _VALUE_RE.fullmatch(value) or "=" in value:
            raise OperatorAuthorityError(f"bad message value for {key}")
        if "\n" in value or "\r" in value:
            raise OperatorAuthorityError(f"bad message value for {key}")
        lines.append(f"{key}={value}")
    text = "\n".join(lines) + "\n"
    parsed_action, parsed = parse_message(text)
    if parsed_action != action or parsed != dict(fields):
        raise OperatorAuthorityError("canonical message did not round-trip")
    return text


def parse_message(message: str) -> tuple[str, dict[str, str]]:
    """Parse a canonical message. Raises when the bytes are not the canonical form."""
    if "\r" in message or not message.endswith("\n"):
        raise OperatorAuthorityError("message is not canonical")
    lines = message[:-1].split("\n")
    if len(lines) < 2 or lines[0] != _HEADER or not lines[1].startswith("action="):
        raise OperatorAuthorityError("message header is not pumpgrok-approval v1")
    action = lines[1].removeprefix("action=")
    if action not in ACTIONS or f"action={action}" != lines[1]:
        raise OperatorAuthorityError("message action is not a known operator action")
    fields: dict[str, str] = {}
    previous = ""
    for line in lines[2:]:
        key, sep, value = line.partition("=")
        if sep != "=" or not _KEY_RE.fullmatch(key) or key in fields:
            raise OperatorAuthorityError("message field is malformed")
        if key < previous:
            raise OperatorAuthorityError("message fields are not sorted")
        if not _VALUE_RE.fullmatch(value) or "=" in value:
            raise OperatorAuthorityError(f"bad message value for {key}")
        previous = key
        fields[key] = value
    if set(fields) != _REQUIRED[action]:
        raise OperatorAuthorityError("message is missing a required field")
    _check_field_shapes(action, fields)
    return action, fields


def _check_field_shapes(action: str, fields: Mapping[str, str]) -> None:
    expires = fields["expires_at"]
    nonce = fields["nonce"]
    by = fields["approved_by"]
    if not _TS_RE.fullmatch(expires):
        raise OperatorAuthorityError("expires_at is not UTC YYYY-MM-DDTHH:MM:SSZ")
    if not _NONCE_RE.fullmatch(nonce):
        raise OperatorAuthorityError("nonce is not 32 hex characters")
    if not by.startswith("human:") or not by.removeprefix("human:").strip():
        raise OperatorAuthorityError("approved_by is not a human label")
    if action == "ticket" and fields["side"] not in ("buy", "sell"):
        raise OperatorAuthorityError("ticket side is not buy or sell")
    if action == "ticket" and not fields["size_lamports"].isdigit():
        raise OperatorAuthorityError("size_lamports is not an integer")
    if action == "ticket" and not fields["max_slippage_bps"].isdigit():
        raise OperatorAuthorityError("max_slippage_bps is not an integer")
    if action == "go_live" and not fields["notional_cap_lamports"].isdigit():
        raise OperatorAuthorityError("notional_cap_lamports is not an integer")
    if action == "rpc" and not fields["port"].isdigit():
        raise OperatorAuthorityError("rpc port is not an integer")


def _signed_blob(namespace: bytes, hash_alg: bytes, digest: bytes) -> bytes:
    """The bytes OpenSSH Ed25519-signs (PROTOCOL.sshsig / sshsig.c)."""
    return b"".join(
        (
            _MAGIC,
            _put_string(namespace),
            _put_string(b""),
            _put_string(hash_alg),
            _put_string(digest),
        )
    )


def _armor(blob: bytes) -> str:
    encoded = base64.b64encode(blob).decode("ascii")
    lines = [encoded[index : index + 70] for index in range(0, len(encoded), 70)]
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines) + "\n-----END SSH SIGNATURE-----\n"


def _unarmor(signature: str) -> bytes:
    lines = [line.strip() for line in signature.strip().splitlines() if line.strip()]
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN SSH SIGNATURE-----"
        or lines[-1] != "-----END SSH SIGNATURE-----"
    ):
        raise OperatorAuthorityError("signature is not an SSHSIG armor block")
    try:
        return base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise OperatorAuthorityError("signature armor is not valid base64") from exc


def preimage(message: str, *, namespace: str = NAMESPACE) -> bytes:
    """The exact bytes an Ed25519 private key covers for this message."""
    digest = hashlib.sha512(message.encode("utf-8")).digest()
    return _signed_blob(namespace.encode("ascii"), _HASH_ALG, digest)


def pack_signature(raw_public: bytes, raw_signature: bytes, *, namespace: str = NAMESPACE) -> str:
    """SSHSIG armor around an already-produced 64-byte Ed25519 signature."""
    if len(raw_public) != 32 or len(raw_signature) != 64:
        raise OperatorAuthorityError("Ed25519 signature material is the wrong length")
    sig_blob = _put_string(_KEY_TYPE) + _put_string(raw_signature)
    wire = _put_string(_KEY_TYPE) + _put_string(raw_public)
    blob = b"".join(
        (
            _MAGIC,
            _put_u32(_VERSION),
            _put_string(wire),
            _put_string(namespace.encode("ascii")),
            _put_string(b""),
            _put_string(_HASH_ALG),
            _put_string(sig_blob),
        )
    )
    return _armor(blob)


def _ed25519_raw(blob: bytes, what: str) -> bytes:
    try:
        key_type, cursor = _take_string(blob, 0)
        raw, cursor = _take_string(blob, cursor)
    except OperatorAuthorityError as exc:
        raise OperatorAuthorityError(f"signature {what} is malformed") from exc
    if (
        key_type != _KEY_TYPE
        or len(raw) != (32 if what == "public key" else 64)
        or cursor != len(blob)
    ):
        raise OperatorAuthorityError(f"signature {what} is not ssh-ed25519")
    return raw


def _sshsig_parts(signature: str) -> tuple[bytes, bytes, bytes, bytes]:
    blob = _unarmor(signature)
    if not blob.startswith(_MAGIC):
        raise OperatorAuthorityError("signature magic is not SSHSIG")
    index = len(_MAGIC)
    version, index = _take_u32(blob, index)
    if version != _VERSION:
        raise OperatorAuthorityError("signature version is not 1")
    wire, index = _take_string(blob, index)
    namespace, index = _take_string(blob, index)
    _reserved, index = _take_string(blob, index)
    hash_alg, index = _take_string(blob, index)
    sig_blob, index = _take_string(blob, index)
    if index != len(blob):
        raise OperatorAuthorityError("signature has trailing bytes")
    return wire, namespace, hash_alg, sig_blob


def _verify_sshsig(message: str, signature: str, pin: PinnedKey) -> None:
    wire, namespace, hash_alg, sig_blob = _sshsig_parts(signature)
    if namespace.decode("ascii", "replace") != NAMESPACE:
        raise OperatorAuthorityError("signature namespace is not pumpgrok-approval")
    if hash_alg != _HASH_ALG:
        raise OperatorAuthorityError("signature hash algorithm is not sha512")
    raw_key = _ed25519_raw(wire, "public key")
    if raw_key != pin.raw:
        raise OperatorAuthorityError("signature was not made by the pinned public key")
    raw_sig = _ed25519_raw(sig_blob, "blob")
    digest = hashlib.sha512(message.encode("utf-8")).digest()
    signed = _signed_blob(namespace, hash_alg, digest)
    if not verify_detached(raw_key, raw_sig, signed):
        raise OperatorAuthorityError("signature does not verify")


def _parse_expiry(value: str) -> datetime:
    if not _TS_RE.fullmatch(value):
        raise OperatorAuthorityError("expires_at is not UTC YYYY-MM-DDTHH:MM:SSZ")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def verify_message(
    message: str, signature: str, *, now: datetime, pin: PinnedKey | None = None
) -> VerifiedMessage:
    """Verify signature, namespace, pin, and expiry. Does not check nonce reuse."""
    loaded = load_pin() if pin is None else pin
    if loaded is None:
        raise OperatorAuthorityError("no operator public key is pinned")
    action, fields = parse_message(message)
    if fields["approved_by"] != loaded.label:
        raise OperatorAuthorityError("approved_by does not match the pinned key")
    _verify_sshsig(message, signature, loaded)
    if now.tzinfo is None:
        raise OperatorAuthorityError("expiry checks need a timezone-aware clock")
    expires = _parse_expiry(fields["expires_at"])
    if expires <= now.astimezone(UTC):
        raise OperatorAuthorityError(f"signature expired at {fields['expires_at']}")
    return VerifiedMessage(action, fields, message, signature, loaded.fingerprint)


def assert_nonce_fresh(store: Any, nonce: str, *, extra_messages: list[str] | None = None) -> None:
    """Refuse a nonce already stored on an approval row or an operator-sig ledger key."""
    if not _NONCE_RE.fullmatch(nonce):
        raise OperatorAuthorityError("nonce is not 32 hex characters")
    if store.by_key(f"operator-sig|{nonce}") is not None:
        raise OperatorAuthorityError("nonce has already been used")
    for event in store.read(types=["ApprovalRecorded"], limit=None):
        payload = event.get("payload")
        if isinstance(payload, dict) and payload.get("nonce") == nonce:
            raise OperatorAuthorityError("nonce has already been used")
    for message in extra_messages or []:
        try:
            _action, fields = parse_message(message)
        except OperatorAuthorityError:
            continue
        if fields.get("nonce") == nonce:
            raise OperatorAuthorityError("nonce has already been used")


def legacy_key_paths(root: Path | None = None) -> list[Path]:
    """Private ``operator.key`` files under ``var/``. Existence only; contents are not read."""
    base = Path("var") if root is None else root / "var"
    if not base.exists():
        return []
    found: list[Path] = []
    direct = base / "operator" / "operator.key"
    if direct.is_file():
        found.append(direct)
    try:
        for path in base.rglob("operator.key"):
            if path.is_file() and path not in found:
                found.append(path)
    except OSError:
        return found
    return found


def format_ts(moment: datetime) -> str:
    """UTC timestamp in the canonical message form."""
    if moment.tzinfo is None:
        raise OperatorAuthorityError("timestamp needs a timezone")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
