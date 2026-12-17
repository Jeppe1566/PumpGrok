"""Ephemeral Ed25519 operator keys for tests. Nothing here is a real credential.

The private key lives only in the test process. The pin file is a temp public key.
"""

from __future__ import annotations

import base64
import contextvars
import struct
from datetime import datetime
from pathlib import Path

from solders.keypair import Keypair

from pumpgrok.core.approvals import ApprovalRecord
from pumpgrok.core.manifests import EXPECTED_SEAT_IDS, roster_tool_names
from pumpgrok.core.operator_authority import (
    NAMESPACE,
    PinnedKey,
    canonical_message,
    new_nonce,
    pack_signature,
    parse_message,
    parse_public_key_line,
    preimage,
    write_pin,
)
from pumpgrok.ledger import operator_choices as oc
from pumpgrok.ledger.autonomy import autonomy_rows
from pumpgrok.ledger.store import LedgerStore

_CURRENT: contextvars.ContextVar[TestOperator | None] = contextvars.ContextVar(
    "pumpgrok_test_operator", default=None
)
FAR_EXPIRY = "2099-01-01T00:00:00Z"


class TestOperator:
    """One generated keypair and its public pin."""

    __test__ = False

    def __init__(self, keypair: Keypair, pin: PinnedKey) -> None:
        self.keypair = keypair
        self.pin = pin

    @classmethod
    def generate(cls) -> TestOperator:
        keypair = Keypair()
        raw = bytes(keypair.pubkey())

        def put(data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + data

        wire = put(b"ssh-ed25519") + put(raw)
        line = "ssh-ed25519 " + base64.b64encode(wire).decode("ascii") + " test-operator"
        return cls(keypair, parse_public_key_line(line))

    @property
    def label(self) -> str:
        return self.pin.label

    def sign(self, message: str, *, namespace: str = NAMESPACE) -> str:
        raw = bytes(self.keypair.sign_message(preimage(message, namespace=namespace)))
        return pack_signature(bytes(self.keypair.pubkey()), raw, namespace=namespace)

    def message(self, action: str, fields: dict[str, str]) -> str:
        body = {
            **fields,
            "nonce": new_nonce(),
            "expires_at": FAR_EXPIRY,
            "approved_by": self.label,
        }
        return canonical_message(action, body)


def current_test_operator() -> TestOperator:
    operator = _CURRENT.get()
    if operator is None:
        raise RuntimeError("test operator pin is not installed")
    return operator


def install_operator(operator: TestOperator) -> contextvars.Token[TestOperator | None]:
    return _CURRENT.set(operator)


def reset_operator(token: contextvars.Token[TestOperator | None]) -> None:
    _CURRENT.reset(token)


def signed_tool_choice(
    store: LedgerStore,
    *,
    seat: str,
    tool: str,
    decision: str,
    now: datetime,
    contracts_dir: Path | None = None,
    operator_dir: Path | None = None,
) -> dict[str, object]:
    """Record one signed seat grant with the test operator key."""
    operator = current_test_operator()
    message = operator.message("seat_grant", {"seat": seat, "tool": tool, "decision": decision})
    return oc.record_tool_choice(
        store,
        seat=seat,
        tool=tool,
        decision=decision,
        now=now,
        message=message,
        signature=operator.sign(message),
        contracts_dir=contracts_dir,
        operator_dir=operator_dir,
    )


def signed_rpc_choice(
    store: LedgerStore,
    *,
    url: str,
    configured_urls: list[str] | tuple[str, ...],
    now: datetime,
    operator_dir: Path | None = None,
) -> dict[str, object]:
    operator = current_test_operator()
    chosen = oc.endpoint_choice(url, configured_urls)
    message = operator.message(
        "rpc",
        {"scheme": chosen.scheme, "host": chosen.host, "port": str(chosen.port)},
    )
    return oc.record_rpc_choice(
        store,
        url=url,
        configured_urls=configured_urls,
        now=now,
        message=message,
        signature=operator.sign(message),
        operator_dir=operator_dir,
    )


def signed_autonomy(store: LedgerStore, policy: str, now: datetime) -> None:
    """Signed autonomy grant plus the journal rows older tests also assert."""
    operator = current_test_operator()
    message = operator.message("autonomy", {"policy": policy})
    oc.record_autonomy_choice(
        store,
        policy=policy,
        now=now,
        message=message,
        signature=operator.sign(message),
        operator_dir=Path(store.path).parent / "operator",
    )
    store.append_batch(
        autonomy_rows(
            policy,
            operator.label,
            previous="manual-ticket",
            ts_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            source="paper",
            correlation_id="desk",
        )
    )


def seed_roster_grants(
    store: LedgerStore, now: datetime, *, operator_dir: Path | None = None
) -> None:
    """Sign an allow for every roster tool. Replaces the old HMAC seed."""
    operator = current_test_operator()
    for seat in EXPECTED_SEAT_IDS:
        for tool in sorted(roster_tool_names(oc.DEFAULT_CONTRACTS_DIR, seat)):
            message = operator.message(
                "seat_grant", {"seat": seat, "tool": tool, "decision": "allow"}
            )
            oc.record_tool_choice(
                store,
                seat=seat,
                tool=tool,
                decision="allow",
                now=now,
                message=message,
                signature=operator.sign(message),
                operator_dir=operator_dir,
            )


def write_operator_pin(path: Path, operator: TestOperator) -> None:
    write_pin(path, operator.pin)


def sign_human_record(record: ApprovalRecord) -> ApprovalRecord:
    """Attach a test-operator ticket signature. Signed and non-ticket rows pass through."""
    if record.signature or record.kind not in ("human_buy", "human_sell", "exit_rule"):
        return record
    operator = current_test_operator()
    side = "buy" if record.kind == "human_buy" else "sell"
    message = operator.message(
        "ticket",
        {
            "ticket_id": record.ticket_id or "SOL-20260101-001",
            "side": side,
            "mint": record.mint or "mint",
            "size_lamports": str(record.size_lamports or 0),
            "max_slippage_bps": str(record.max_slippage_bps or 0),
        },
    )
    _action, fields = parse_message(message)
    return record.model_copy(
        update={
            "approved_by": operator.label,
            "signed_message": message,
            "signature": operator.sign(message),
            "nonce": fields["nonce"],
            "expires_at": fields["expires_at"],
        }
    )


def attach_ticket_signature(payload: dict[str, object]) -> dict[str, object]:
    """Sign a human trade payload with the test operator. Other kinds pass through."""
    kind = str(payload.get("kind", ""))
    if kind not in ("human_buy", "human_sell", "exit_rule"):
        return payload
    operator = current_test_operator()
    side = "buy" if kind == "human_buy" else "sell"
    message = operator.message(
        "ticket",
        {
            "ticket_id": str(payload.get("ticket_id") or "SOL-20260101-001"),
            "side": side,
            "mint": str(payload.get("mint") or "mint"),
            "size_lamports": str(payload.get("size_lamports") or 0),
            "max_slippage_bps": str(payload.get("max_slippage_bps") or 0),
        },
    )
    _action, fields = parse_message(message)
    signed = dict(payload)
    signed["approved_by"] = operator.label
    signed["signed_message"] = message
    signed["signature"] = operator.sign(message)
    signed["nonce"] = fields["nonce"]
    signed["expires_at"] = fields["expires_at"]
    return signed


def sign_clear(record: object, reason: str, *, action: str = "halt_clear") -> object:
    """Return a copy of an ApprovalRecord whose clear signature matches ``reason``."""
    if not isinstance(record, ApprovalRecord):
        raise TypeError("sign_clear needs an ApprovalRecord")
    operator = current_test_operator()
    extra: dict[str, str] = {"reason": reason}
    if action == "strategy_kill":
        raise OperatorAuthorityErrorStub("use sign_strategy")
    message = operator.message(action, extra)
    _action, fields = parse_message(message)
    return record.model_copy(
        update={
            "approved_by": operator.label,
            "raw_message": reason,
            "signed_message": message,
            "signature": operator.sign(message),
            "nonce": fields["nonce"],
            "expires_at": fields["expires_at"],
        }
    )


class OperatorAuthorityErrorStub(RuntimeError):
    pass
