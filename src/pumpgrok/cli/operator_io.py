"""Print a canonical operator message and read the pasted SSHSIG armor.

Authority is the signature, not the terminal. A pipe may carry a signature the
operator produced on another machine. Anything that does not verify is refused.
"""

from __future__ import annotations

import sys

from pumpgrok.cli.errors import _say
from pumpgrok.core.operator_authority import SIGN_COMMAND


def accept_signature(message: str) -> str:
    """Show ``message`` and the sign command, then read an SSHSIG armor block."""
    _say(sys.stderr, "----- BEGIN MESSAGE -----")
    _say(sys.stderr, message.rstrip("\n"))
    _say(sys.stderr, "----- END MESSAGE -----")
    _say(sys.stderr, "Sign that exact text on the operator machine:")
    _say(sys.stderr, SIGN_COMMAND)
    _say(sys.stderr, "Paste message.txt.sig. The block ends at -----END SSH SIGNATURE-----")
    lines: list[str] = []
    while True:
        try:
            line = sys.stdin.readline()
        except OSError as exc:
            raise EOFError("no signature was pasted") from exc
        if line == "":
            break
        lines.append(line)
        if line.strip() == "-----END SSH SIGNATURE-----":
            break
    signature = "".join(lines).strip()
    if not signature:
        raise EOFError("no signature was pasted")
    return signature + ("\n" if not signature.endswith("\n") else "")
