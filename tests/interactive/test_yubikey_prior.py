"""Regression tests for prior hybrid fixtures and missing-data decryption."""
import unittest
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from unittest.mock import patch

from bech32 import bech32_decode, convertbits
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem

from yubikey_prior import old_hybrid_identity
import yubikey_protocol as protocol


class FixtureTests(unittest.TestCase):
    def test_recognizes_only_certificate_seed_format(self):
        key = ec.generate_private_key(ec.SECP256R1())
        builder = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(x509.Name([]))
                   .public_key(key.public_key()).serial_number(1).not_valid_before(datetime.now(timezone.utc))
                   .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1)))
        def cert(b):
            return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        self.assertIsNone(old_hybrid_identity(cert(builder), '123', 2))
        pq = mlkem.MLKEM768PrivateKey.generate()
        ext = x509.UnrecognizedExtension(x509.ObjectIdentifier('1.3.6.1.4.1.64829.1.1'), b'\x04\x40' + pq.private_bytes_raw())
        stub, recipient = old_hybrid_identity(cert(builder.add_extension(ext, True)), '123', 2)
        point = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        for value, want_hrp, want_bytes in [(stub, 'age-plugin-yubikey-', b'{\0\0\0\x83' + sha256(point).digest()[:4]),
                                            (recipient, 'age1tagpq', pq.public_key().public_bytes_raw() + point)]:
            hrp, data = bech32_decode(value)
            self.assertEqual(hrp, want_hrp)
            self.assertEqual(bytes(convertbits(data, 5, 8, False)), want_bytes)


class MissingDataProtocolTests(unittest.TestCase):
    def test_requires_stanza_error_not_a_pin_error_or_silent_skip(self):
        wrapped = [(['recipient-stanza', '0', 'mlkem768p256tagv2', 'tag', 'enc'], b'body')]
        header = ['error', 'stanza', '0', '0']
        failure = [(header, b'This YubiKey does not hold the ML-KEM private key for this key slot.')]
        generic = [(header, b'Failed to decrypt YubiKey stanza')]
        for replies in (failure, generic, [], [(['error', 'identity', '0'], b'bad PIN')]):
            with self.subTest(replies=replies), patch.object(protocol, 'run', side_effect=[wrapped, replies] * 2) as run:
                if replies != failure:
                    with self.assertRaises(AssertionError):
                        protocol.exercise_missing_data('plugin', 'stub', 'recipient', '123', 'pin', 3)
                else:
                    protocol.exercise_missing_data('plugin', 'stub', 'recipient', '123', 'pin', 3)
                    self.assertEqual([call.args[2][0][0] for call in run.call_args_list[::2]],
                                     ['add-recipient recipient', 'add-identity stub'])
