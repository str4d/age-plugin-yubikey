# End-to-end YubiKey tests

Run the suite from the repository root on Linux or macOS with a dedicated test
YubiKey, `ykman` 5.9.x, `openssl`, and Python with `pexpect`, `cryptography`, and `bech32`:

```sh
cargo build --locked
python3 -m venv .venv && .venv/bin/pip install pexpect bech32 'cryptography>=50'
.venv/bin/python tests/interactive/yubikey_surface.py --provision \
    --serial "$SERIAL" --empty-slot 4
```

Use your test token's decimal serial and an available retired slot (1–20).
Connect only that token and close other provisioning tools. The token must have
a non-default PIV PIN and a non-default, PIN-protected management key (TDES,
AES-128, AES-192, or AES-256). The runner asks for the PIN once (or reads
`YUBIKEY_TEST_PIN`) and handles the CLI, wizard, and plugin prompts.
**Touch the YubiKey when it blinks.** The runner does not reset the token or
change credentials. **Hybrid provisioning may initialize the shared
sealing key in the PIN-protected Cardholder Iris Images object.** This key
remains on the token after cleanup; do not run another provisioner concurrently.
Only use a binary you trust with the test token and its PIN.

## What runs

- Generate via the CLI with its default policies (`once`/`always`); check the
  generated output against `--identity`, `--list`, and `--list-all`, with and
  without serial filtering, and check occupied-slot refusal.
- Test implicit slot selection if the plugin's first free slot is one you
  supplied; otherwise report `SKIP` and generate with an explicit slot.
- Drive wizard cancellation, export an existing identity, and decline and
  approve overwriting an identity file in a temporary directory.
- Check that CLI generation defaults to a hybrid `age1tagpq1…` recipient.
  Check that its certificate carries the ML-KEM public key and its slot data
  object contains a sealed private key bound to the certificate's P-256 key.
  Force-replace it with an explicit `--type tagpq`, PIN `always` identity and
  repeat those checks. With two slots, generate a second sealed identity and
  decrypt with the first again to check that the token-wide sealing key was reused.
- Remove the test identity's private data object, leaving its certificate and
  P-256 key intact. Listing and wrapping with either the recipient or the stub
  must still work, but unwrapping the resulting hybrid stanza must fail.
- Force-replace **only that test identity** with `--type tag`, PIN `always` and
  touch `cached` (or `always` on firmware without `cached`). Check that its
  new `age1tag1…` recipient and its identity stub both produce the current stanza version.
  Check the `Legacy recipient` comment against the slot certificate: it must
  appear for a plugin-generated non-hybrid key marked earlier than `0.6.0`, and
  must be absent otherwise. When present, test that recipient with `piv-p256`.
- Reissue that test key's certificate with a non-plugin subject and check that
  only `--list-all` or explicit-slot selection includes it. No pre-existing
  external certificate is needed.
- Generate a new hybrid identity through the wizard with `--type tagpq` and
  `never`/`never`; check that its slot object contains the plaintext ML-KEM seed
  rather than a sealed entry. For each
  identity, wrap random file keys via both the public recipient and the identity
  stub, then decrypt them. Also check that unrelated stanzas are ignored.

One slot is sufficient: the runner cleans and reuses it. Supply a second slot
(e.g. `--empty-slot 4,5`) to exercise two identities coexisting. To check an
identity from an earlier build, pass `--prior-identity PATH`; it must describe
a different slot on the selected token and is never written. The saved identity
must be copied before changing the binary or token contents, and the suite
requires its serial and slot to match the slot currently reported for that
serial. In particular, the wire-format prefix (the serial followed by the slot)
must remain the same; do not regenerate the prior stub with the new binary.
Exercise both sides of the v2 boundary: an old stub remains exactly 9 bytes
(serial, slot, and 4-byte tag). A `tag` v2 stub stores the 5-byte serial/slot
prefix, marker `01`, and a 32-byte digest; its legacy projection uses the first
four digest bytes as the v1 tag. A `tagpq` v2 stub stores that prefix, marker
`02`, a 32-byte hybrid-recipient digest, and the 4-byte v1 tag. New stubs produce v2 stanzas and typed identities read the public v1 form.
A 9-byte identity stub is used with `add-identity` in recipient-v1: it must
skip tagged v1/v2 stanzas, and it must produce and decrypt a `piv-p256` stanza
for a compatible non-hybrid pre-0.6 certificate or compatible external
certificate. For other certificates, wrapping with that stub must return an
identity error for identity index 0.
If the slot certificate contains the earlier experimental ML-KEM seed extension,
the suite instead checks that the fixture matches that key and that explicit
`--list` and `--identity` reject it without a P-256 fallback. If its saved
recipient is `age1yubikey1…` and the slot now lists `age1tag1…`, the suite
wraps a file key to the saved recipient and decrypts the resulting
`piv-p256` stanza with the saved identity. The runner prints `RUN`, `PASS`, `SKIP`, and `CLEAN` results.
`--binary PATH` selects a different binary; the default is
`target/debug/age-plugin-yubikey`.

## Slot cleanup

On PIV firmware **before 5.7**, an absent certificate means the slot is
available. Generation may replace a certificate-less private key in a slot
you authorize. Teardown deletes the test certificate and verifies its absence;
it does not try to delete the private key. On **5.7 and later**, both key and
certificate must be absent before the test, and both are removed afterward.
A present but invalid certificate never counts as an empty slot. On either
firmware, a disposable slot must also have no associated PIV data object before
provisioning. Cleanup removes the test slot's data object before removing its
certificate; it does not remove the token-wide sealing key.

Teardown runs after success and on test exceptions. It checks the test
certificate's name and fingerprint before deleting anything and does not
change the CHUID. If the token is removed, the process is killed, or ownership
cannot be verified, inspect the reported slot before rerunning. Certificates
left by earlier runs are not adopted or deleted.
