#!/usr/bin/env python3
"""Exercise age-plugin-yubikey with a dedicated YubiKey. See HARDWARE.md."""
import argparse
from contextlib import contextmanager, ExitStack
import getpass
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from yubikey_cleanup import (authenticated_ykman, cleanup_owned, openssl, owned_snapshot,
                             read_cert_der, read_slot_data, remove_owned_slot_data, slot_subject)
from yubikey_hybrid import check_hybrid_storage
from yubikey_provision import first_free_slot, generate, preflight, preflight_device, ykman
from yubikey_protocol import check, exercise, exercise_missing_data, old_identity_stub


def cli(binary, args, timeout, error=None):
    p = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=timeout, start_new_session=True)
    if error is None:
        check(p.returncode == 0, f"{args[0]}: unexpected exit {p.returncode}")
    else:
        check(p.returncode != 0 and error in p.stderr and "panicked" not in p.stderr,
              f"{args[0]}: expected diagnostic {error!r}")
    return p.stdout, p.stderr


def field(record, label):
    matches = re.findall(r"(?m)^#\s*" + re.escape(label) + r": ([^\n]+)$", record)
    check(len(matches) == 1, f"missing or duplicated {label} field")
    return matches[0]


def check_saved_stub(saved_stub, current_stub, kind):
    check(saved_stub in (current_stub, old_identity_stub(current_stub, kind)),
          'prior identity stub no longer matches the token')


def check_legacy_comment(subject, recipient, *outputs):
    # The version belongs to this identity, not necessarily to the binary reading it.
    org = re.search(rb'(?m)^[ \t]*O[ \t]*=[ \t]*(.*)$', subject)
    ou = re.search(rb'(?m)^[ \t]*OU[ \t]*=[ \t]*(.*)$', subject)
    version = re.fullmatch(rb'0\.([0-9]+)\.[0-9]+(?:[-+][^\s]+)?', ou[1].strip()) if ou else None
    required = (recipient.startswith('age1tag1') and org and org[1].strip() == b'age-plugin-yubikey'
                and version and int(version[1]) < 6)
    legacy = None
    for text in outputs:
        lines = re.findall(r'(?m)^#[ \t]*Legacy recipient:([^\n]*)$', text)
        if not required:
            check(not lines, 'unexpected legacy recipient comment for this identity')
        else:
            check(len(lines) == 1, 'expected exactly one legacy recipient comment for this identity')
            value = lines[0].strip()
            check(re.fullmatch(r'age1yubikey1[0-9a-z]+', value), 'invalid legacy recipient comment')
            check(legacy is None or value == legacy, 'legacy recipient differs between outputs')
            legacy = value
    return legacy


def slot_output(binary, serial, slot, timeout):
    args = ["--serial", serial, "--slot", str(slot)]
    identity, err = cli(binary, ["--identity", *args], timeout)
    listing, _ = cli(binary, ["--list", *args], timeout)
    recipient = field(identity, "Recipient")
    stub = identity.strip().splitlines()[-1]
    check(re.fullmatch(r"AGE-PLUGIN-YUBIKEY-1[0-9A-Z]+", stub), "missing identity stub")
    # V2 stores serial/slot (5 bytes), marker, and a 32-byte digest; hybrid
    # payloads also carry the four-byte v1 tag used by legacy identities.
    from yubikey_protocol import _decode_identity
    stub_hrp, stub_payload = _decode_identity(stub)
    check(stub_hrp == 'age-plugin-yubikey-' and
          ((len(stub_payload) == 38 and stub_payload[5] == 1) or
           (len(stub_payload) == 42 and stub_payload[5] == 2)),
          "identity stub is not a v2 tag or hybrid payload")
    check(listing.strip().splitlines()[-1] == recipient and recipient in err,
          "identity, non-terminal recipient output, and listing disagree")
    check(field(identity, "Serial") == f"{serial}, Slot: {slot}", "wrong serial or slot")
    check(all(field(identity, k) == field(listing, k)
              for k in ("Serial", "Name", "Created", "PIN policy", "Touch policy")),
          "metadata differs between identity and listing")
    return identity.strip(), listing.strip(), stub, recipient


class Suite:
    def __init__(self, binary, serial, pin, timeout, version):
        self.binary, self.serial, self.pin = binary, serial, pin
        self.timeout, self.version = timeout, version
        self.owned = {}  # slot -> (unique certificate CN, (certificate digest, data-object digest))
        self.pending = {}  # expected CN if generation fails before we capture the new certificate
        self.nonce = secrets.token_hex(12)

    def read(self, slot):
        return slot_output(self.binary, self.serial, slot, self.timeout)

    def snapshot(self, slot, name):
        return owned_snapshot(self.serial, slot, name, self.timeout, self.version)

    @contextmanager
    def track(self, slot):
        # Establish that all per-slot objects were empty before allowing writes.
        preflight(self.serial, [slot], self.timeout, self.version)
        try:
            yield
        finally:
            failure = sys.exc_info()[1]
            try:
                self.clean_slot(slot)
            except Exception as cleanup_error:
                if failure is not None:
                    raise RuntimeError(f'{failure}\nCLEANUP FAILED (slot {slot}): {cleanup_error}') from None
                raise

    def clean_slot(self, slot):
        entry = self.owned.pop(slot, None)
        pending = self.pending.pop(slot, None)
        if pending is not None:
            # A partially completed generation has no committed ownership snapshot.
            # Never adopt by CN alone: the certificate, key, and object binding may
            # belong to an unrelated or previously existing identity.
            from yubikey_provision import has_certificate_object
            check(not has_certificate_object(self.serial, slot, self.timeout),
                  f'slot {slot}: interrupted generation left data without a committed ownership snapshot')
            entry = None
        if entry is not None:
            name, fingerprint = entry
            cleanup_owned(self.serial, slot, name, fingerprint, self.pin, self.timeout, self.version)
        else:
            # Do not guess who owns a certificate-less key after an interrupted write.
            preflight(self.serial, [slot], self.timeout, self.version)
        print(f"CLEAN slot {slot}: verified empty for this firmware", flush=True)

    def create(self, slot, case, policy, touch, *, first_free=False, wizard=False, replace=False, identity_type=None):
        from yubikey_tui import generate_tui
        name = f"surface-{self.nonce}-{slot}-{case}"
        print(f"RUN {case}: slot {slot}, PIN={policy or 'once (default)'}, "
              f"touch={touch or 'always (default)'}; touch the token when it blinks", flush=True)
        if replace:
            prev_name, prev_digest = self.owned[slot]
            check(self.snapshot(slot, prev_name) == prev_digest, "slot changed; refusing --force")
            _, _, old_stub, old_recipient = self.read(slot)
        else:
            self.expect_empty(slot)
        self.pending[slot] = name
        if wizard:
            output = generate_tui(self.binary, self.serial, slot, name, policy, touch,
                                  self.pin, self.timeout, self.version)
        else:
            output = generate(self.binary, self.serial, slot, name, policy, touch, self.pin, self.timeout,
                              version=self.version, replace_test_key=replace, first_free=first_free,
                              identity_type=identity_type)
        self.owned[slot] = (name, self.snapshot(slot, name))
        del self.pending[slot]
        record = self.read(slot)
        identity, _, stub, recipient = record
        expected_hrp = 'age1tag1' if identity_type == 'tag' else 'age1tagpq1'
        check(recipient.startswith(expected_hrp), f'expected a {expected_hrp} recipient')
        check(stub in output.splitlines() and recipient in output, "generation and later reads disagree")
        check(field(identity, "Name") == name and field(identity, "Created").strip(), "wrong certificate metadata")
        for label, expected in [("PIN policy", policy or 'once'), ("Touch policy", touch or 'always')]:
            check(field(identity, label).split()[0].lower() == expected, f"wrong {label}")
        if replace:
            check(stub != old_stub and recipient != old_recipient, "--force did not replace the key")
        data = read_slot_data(self.serial, slot, self.timeout)
        if identity_type == 'tag':
            check(data is None, 'a non-hybrid key was generated with unexpected slot data')
        else:
            check(data is not None, 'hybrid generation did not write a slot data object')
            check_hybrid_storage(read_cert_der(self.serial, slot, self.timeout), data, policy or 'once')
        self.check_lists(record)
        cli(self.binary, ["--generate", "--serial", self.serial, "--slot", str(slot)], self.timeout, "is not empty")
        self.round_trip(slot, record, output)
        print(f"PASS {case}: generation, metadata, lists, overwrite refusal, wrap/unwrap", flush=True)
        return record

    def expect_empty(self, slot):
        cli(self.binary, ["--list", "--serial", self.serial, "--slot", str(slot)], self.timeout,
            "does not contain an age identity or compatible key")

    def check_lists(self, record, external=False):
        identity, listing, _, _ = record
        for flag in ("--identity", "--list", "--list-all"):
            scoped, _ = cli(self.binary, [flag, "--serial", self.serial], self.timeout)
            unscoped, _ = cli(self.binary, [flag], self.timeout)
            check(scoped == unscoped, f"{flag} serial filtering changed the single-device result")
            expect = not external or flag == "--list-all"
            check(((identity if flag == "--identity" else listing) in scoped) == expect,
                  f"{flag} did not apply the expected ownership filter")

    def round_trip(self, slot, record, *other_outputs, prior_recipient=None):
        identity, listing, stub, recipient = record
        policy = field(identity, 'PIN policy').split()[0]
        stanza_type = 'p256tag' if recipient.startswith('age1tag1') else 'mlkem768p256tag'
        old_stub = old_identity_stub(stub, 'tag' if stanza_type == 'p256tag' else 'tagpq')
        subject = slot_subject(self.serial, slot, self.timeout)
        legacy = check_legacy_comment(subject, recipient, identity, listing, *other_outputs)
        if prior_recipient is not None and prior_recipient != recipient:
            check(legacy == prior_recipient, 'legacy recipient does not match the saved identity file')
        legacy_eligible = (legacy is not None or
                           (recipient.startswith('age1tag1') and
                            b'O=age-plugin-yubikey' not in subject))
        exercise(self.binary, stub, old_stub, recipient, stanza_type, self.serial,
                 None if policy == 'Never' else self.pin, self.timeout,
                 require_pin=policy == 'Always', legacy=legacy,
                 legacy_eligible=legacy_eligible)

    def missing_hybrid_data(self, slot, record):
        name, fingerprint = self.owned[slot]
        remove_owned_slot_data(self.serial, slot, name, fingerprint, self.pin, self.timeout, self.version)
        self.owned[slot] = (name, self.snapshot(slot, name))
        check(self.read(slot) == record, 'removing private data changed the public identity or recipient')
        self.check_lists(record)
        exercise_missing_data(self.binary, record[2], record[3], self.serial, self.pin, self.timeout)
        print('PASS missing hybrid data: listing and wrapping still work; decryption fails', flush=True)

    def external_certificate(self, slot, record):
        # Reissue only our own test certificate with a non-plugin subject. Supply
        # the public key explicitly so this works even without GET METADATA.
        name, digest = self.owned[slot]
        check(self.snapshot(slot, name) == digest, "slot changed; refusing to replace certificate")
        address = f"{0x81 + slot:02X}"
        cert = ykman(['-d', self.serial, 'piv', 'certificates', 'export', address, '-'], self.timeout)
        check(cert.returncode == 0, 'could not read test certificate')
        with TemporaryDirectory() as tmp:
            pubkey = Path(tmp) / 'pubkey.pem'
            pubkey.write_bytes(openssl(['x509', '-noout', '-pubkey'], cert.stdout, self.timeout))
            self.pending[slot] = name
            authenticated_ykman(self.serial, ['certificates', 'generate', '--no-update-chuid',
                                '--subject', f'CN={name}', address, str(pubkey)], self.pin, self.timeout)
        self.owned[slot] = (name, self.snapshot(slot, name))
        del self.pending[slot]
        external = self.read(slot)
        check(external[2:] == record[2:], 'reissuing only the certificate changed the recipient')
        self.check_lists(external, external=True)
        self.round_trip(slot, external)
        print('PASS external certificate: list filtering, explicit identity and decryption', flush=True)


def hardware(binary, opts, pin):
    from yubikey_tui import exercise_tui
    serial, timeout, allowed = opts.serial, opts.timeout, opts.empty_slot
    version = preflight_device(serial, timeout)
    preflight(serial, allowed, timeout, version)
    suite = Suite(binary, serial, pin, timeout, version)
    if opts.prior_identity:
        prior = opts.prior_identity.read_text(encoding='utf-8')
        loc = re.fullmatch(r'(\d+), Slot: (\d+)', field(prior, 'Serial'))
        check(loc and loc[1] == serial and 1 <= int(loc[2]) <= 20 and int(loc[2]) not in allowed,
              'prior fixture must refer to a separate existing slot on the selected device')
        from yubikey_prior import old_hybrid_identity
        slot = int(loc[2])
        saved = prior.strip().splitlines()[-1], field(prior, 'Recipient')
        old_hybrid = old_hybrid_identity(read_cert_der(serial, slot, timeout), serial, slot)
        if old_hybrid is not None:
            check(saved == old_hybrid, 'prior hybrid fixture does not match the slot certificate')
            for flag in ('--list', '--identity'):
                cli(binary, [flag, '--serial', serial, '--slot', str(slot)], timeout,
                    'does not contain an age identity or compatible key')
            print('PASS prior certificate-seed hybrid: recognized fixture rejected without fallback', flush=True)
        else:
            record = suite.read(slot)
            kind = 'tag' if record[3].startswith('age1tag1') else 'tagpq'
            check_saved_stub(saved[0], record[2], kind)
            suite.round_trip(slot, record, prior_recipient=saved[1])
            print('PASS prior identity file and recipient', flush=True)

    else:
        print('SKIP prior identity: no earlier identity file supplied', flush=True)

    implicit = first_free_slot(serial, allowed, timeout, version)
    if implicit is None:
        print('SKIP implicit slot selection: cannot prove the first free slot is authorized; '
              'testing explicit selection instead', flush=True)
    slot = implicit or allowed[0]
    others = [s for s in allowed if s != slot]
    with ExitStack() as stack:
        stack.enter_context(suite.track(slot))
        record = suite.create(slot, 'cli', None, None, first_free=implicit is not None)
        exercise_tui(binary, serial, slot, field(record[0], 'Name'), record[2], record[3], timeout)
        print('PASS wizard: cancel, export existing identity, refuse and approve file overwrite', flush=True)
        touch = 'cached' if version >= (4, 3, 0) else 'always'
        if touch != 'cached':
            print('SKIP cached touch: unsupported by this firmware', flush=True)
        record = suite.create(slot, 'sealed-replacement', 'always', 'never', replace=True, identity_type='tagpq')
        if others:
            with suite.track(others[0]):
                suite.create(others[0], 'second-sealed', 'once', 'never', identity_type='tagpq')
                # Provisioning another slot must not change the key sealing the first slot.
                suite.round_trip(slot, record)
        suite.missing_hybrid_data(slot, record)
        record = suite.create(slot, 'force', 'always', touch, replace=True, identity_type='tag')
        suite.external_certificate(slot, record)
        if others:
            wizard_slot = others[0]
            stack.enter_context(suite.track(wizard_slot))
        else:
            stack.close()  # Return the only authorized slot to the empty state and reuse it.
            wizard_slot = slot
            stack.enter_context(suite.track(slot))
        record = suite.create(wizard_slot, 'wizard', 'never', 'never', wizard=True)
        if others:
            suite.check_lists(suite.read(slot), external=True)
            suite.check_lists(record)
            print('PASS coexisting identities and ownership filtering', flush=True)


def parse_empty_slots(value):
    fields = value.split(',')
    if not all(re.fullmatch(r'[0-9]{1,2}', s) and 1 <= int(s) <= 20 for s in fields):
        raise argparse.ArgumentTypeError('expected slots 1..20 separated by commas, e.g. 4,5')
    slots = [int(s) for s in fields]
    if len(set(slots)) != len(slots):
        raise argparse.ArgumentTypeError('choose distinct disposable slots')
    return slots


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary', type=Path, default=Path('target/debug/age-plugin-yubikey'))
    ap.add_argument('--timeout', type=int, default=90, help='seconds per operation, including physical touch')
    ap.add_argument('--provision', action='store_true', required=True, help='authorize provisioning disposable slots, including initializing the shared sealing key')
    ap.add_argument('--serial', required=True, help='decimal serial of the dedicated test token')
    ap.add_argument('--empty-slot', type=parse_empty_slots, metavar='N[,N...]', required=True,
                    help='comma-separated disposable retired slots, numbered 1..20 (e.g. 4,5)')
    ap.add_argument('--prior-identity', type=Path, help='read-only identity file and slot prepared by an earlier build')
    opts = ap.parse_args()
    if opts.timeout < 1 or not opts.binary.is_file() or not os.access(opts.binary, os.X_OK):
        ap.error('provide an executable binary and a positive timeout')
    if not re.fullmatch(r'[1-9][0-9]*', opts.serial) or int(opts.serial) > 2**32 - 1:
        ap.error('--serial must be a decimal YubiKey serial')
    for tool in ('openssl', 'ykman'):
        if not shutil.which(tool):
            ap.error(f'{tool} is required')
    pin = os.environ.pop('YUBIKEY_TEST_PIN', None)
    os.environ.update(LANG='en_US.UTF-8', LC_ALL='en_US.UTF-8', LANGUAGE='en-US', RUST_LOG='off')
    os.environ.pop('AGEDEBUG', None)
    if pin is None:
        pin = getpass.getpass('Test YubiKey PIV PIN: ')
    check(pin != '123456' and re.fullmatch(r'[!-~]{6,8}', pin), 'use a non-default 6–8 byte printable ASCII test PIN')
    hardware(opts.binary.resolve(), opts, pin)
    print('PASS hardware suite and cleanup')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, RuntimeError, ImportError, subprocess.TimeoutExpired, TimeoutError) as error:
        sys.exit(f'FAIL: {error}')
