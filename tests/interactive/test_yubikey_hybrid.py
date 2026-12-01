import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import StringIO

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from yubikey_hybrid import (
    _HYBRID_OID,
    _MAGIC,
    _HYBRID_ENTRY,
    _PRIVATE_LENGTH,
    _PRIVATE_PREFIX,
    _PUBLIC_PREFIX,
    check_hybrid_storage,
)


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hybrid test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(_HYBRID_OID), _PUBLIC_PREFIX + bytes(1184)
            ),
            critical=True,
        )
        .create_unsigned()
    )
    return cert.public_bytes(serialization.Encoding.DER)


def storage(cert_der, kind, value=None):
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if value is None:
        value = _PRIVATE_PREFIX + bytes(64)
    entry = bytes([len(_HYBRID_ENTRY)]) + _HYBRID_ENTRY + bytes([kind]) + len(value).to_bytes(2, "big") + value
    return _MAGIC + sha256(spki).digest() + entry


class HybridStorageTests(unittest.TestCase):
    def test_never_policy_requires_plaintext_private_der_and_public_certificate(self):
        cert = certificate()
        output = StringIO()
        with redirect_stdout(output):
            check_hybrid_storage(cert, storage(cert, 0), "Never")
        self.assertIn("policy=never, sealed=False", output.getvalue())
        parsed = x509.load_der_x509_certificate(cert)
        extension = parsed.extensions.get_extension_for_oid(x509.ObjectIdentifier(_HYBRID_OID))
        self.assertTrue(extension.critical)
        self.assertEqual(len(extension.value.value), len(_PUBLIC_PREFIX) + 1184)
        self.assertNotIn(_PRIVATE_PREFIX, extension.value.value)

    def test_once_and_always_require_sealed_storage_with_nonce_and_tag(self):
        cert = certificate()
        for policy in ("once", "always"):
            with self.subTest(policy=policy):
                check_hybrid_storage(cert, storage(cert, 1, b"n" * (12 + _PRIVATE_LENGTH + 16)), policy)

    def test_rejects_wrong_binding_or_policy_layout(self):
        cert = certificate()
        object_bytes = bytearray(storage(cert, 0))
        object_bytes[len(_MAGIC)] ^= 1
        with self.assertRaisesRegex(AssertionError, "bound"):
            check_hybrid_storage(cert, object_bytes, "Never")
        with self.assertRaisesRegex(AssertionError, "sealing"):
            check_hybrid_storage(cert, storage(cert, 0), "Always")

    def test_rejects_noncritical_or_wrong_oid_certificate_extension(self):
        cert = x509.load_der_x509_certificate(certificate())
        key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(cert.subject)
            .issuer_name(cert.issuer)
            .public_key(key.public_key())
            .serial_number(cert.serial_number)
            .not_valid_before(cert.not_valid_before_utc)
            .not_valid_after(cert.not_valid_after_utc)
            .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3"), cert.extensions[0].value.value), critical=False)
        )
        wrong = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        with self.assertRaisesRegex(AssertionError, "hybrid public extension"):
            check_hybrid_storage(wrong, storage(certificate(), 0), "Never")

    def test_rejects_plaintext_without_rfc_9935_private_der_prefix(self):
        cert = certificate()
        with self.assertRaisesRegex(AssertionError, "RFC 9935"):
            check_hybrid_storage(cert, storage(cert, 0, b"old seed"), "Never")


if __name__ == "__main__":
    unittest.main()
