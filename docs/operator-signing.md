# Operator signing

The desk accepts an operator action only when an Ed25519 signature over a
canonical message verifies against the public key pinned in
`src/pumpgrok/config/operator_authority.json`. The private key stays on the operator's own
computer. This machine holds the public key only. A terminal and
`var/operator/operator.key` are not authority.

The signature format is OpenSSH SSHSIG, namespace `pumpgrok-approval`.
Stock `ssh-keygen` produces it. The desk verifies it in process.

## 1. Generate the key

On the operator's own computer (Linux), create an Ed25519 key and set a
passphrase when `ssh-keygen` asks. Do not pass an empty `-N`.

```
ssh-keygen -t ed25519 -f ~/.ssh/pumpgrok_operator
```

The private key is `~/.ssh/pumpgrok_operator`. The public key is
`~/.ssh/pumpgrok_operator.pub`. Copy only the public line to the desk machine.
Do not copy the private key.

## 2. Pin the public key

On the desk machine:

```
uv run pumpgrok onboarding init-key
```

`pin-key` is the same command. Paste the single line from
`~/.ssh/pumpgrok_operator.pub`. The command writes
`src/pumpgrok/config/operator_authority.json` with the key and its SHA256 fingerprint.

Commit that file and merge it through review. Until the committed file is
`HEAD`, the pin grants nothing. `pumpgrok doctor` fails while the pin is
empty and prints the fingerprint once a key is pinned. A warning names any
leftover `operator.key` file. That file is not authority.

## 3. Approve a ticket

`uv run pumpgrok approve` prints the canonical message and this command:

```
ssh-keygen -Y sign -n pumpgrok-approval -f ~/.ssh/pumpgrok_operator message.txt
```

Save the message as `message.txt` on the operator computer, run the command,
and paste `message.txt.sig` back. The message names the ticket, side, mint,
size, slippage, a one-time nonce and an expiry. Changing any field, including
the size, makes the signature fail. A used nonce cannot be used again. An
expired signature is not an approval. A ledger row with no valid signature is
not an approval.

Seat grants, RPC choice, autonomy, halt clear, killswitch clear and go-live
use the same print-then-paste flow. `uv run pumpgrok live confirm` still does
not change the execution mode.

## 4. Re-sign existing grants

```
uv run pumpgrok onboarding migrate
```

The command prints the current seat-permission and autonomy grants as one
batch, shows the sign command, and imports the pasted signature. It does not
delete or rewrite `var/operator/operator.key`. Review the batch before
signing. A grant that was recorded without a signature is not in force until
this signature verifies.

## 5. Remove the old key

After doctor shows `authority mode=sshsig` and the grants you re-signed are
listed by `uv run pumpgrok onboarding list`, delete the old private file
yourself:

```
rm var/operator/operator.key
```

The desk never deletes that file. Doctor warns while it still exists.
`var/desk/binding.key` is the doctor channel-binding key. It is not operator
authority. Leave it in place.
