"""Hardware-free checks for generated hybrid YubiKey storage and certificates."""
from hashlib import sha256

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


_MAGIC = b"c2sp.org/piv-data"
_HYBRID_ENTRY = b"c2sp.org/piv-hybrid"
_HYBRID_OID = "1.3.6.1.4.1.64829.3.1"
_PUBLIC_PREFIX = bytes.fromhex(
    "308204b2300b0609608648016503040402038204a100"
)
_PRIVATE_PREFIX = bytes.fromhex(
    "3054020100300b060960864801650304040204428040"
)
_PRIVATE_LENGTH = len(_PRIVATE_PREFIX) + 64


def _hybrid_public_key(cert_der):
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        extension = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(_HYBRID_OID))
    except (ValueError, x509.ExtensionNotFound) as error:
        raise AssertionError("certificate must contain the hybrid public extension") from error
    if cert.signature_algorithm_oid.dotted_string != '1.3.6.1.5.5.7.6.36' or cert.signature:
        raise AssertionError('expected an RFC 9925 unsigned hybrid certificate')
    if not extension.critical:
        raise AssertionError("hybrid public extension must be critical")
    public_key = extension.value.value
    if not public_key.startswith(_PUBLIC_PREFIX) or len(public_key) != 1206:
        raise AssertionError("hybrid extension is not a public ML-KEM-768 key")
    if any(ext.oid.dotted_string == '1.3.6.1.4.1.64829.1.1' for ext in cert.extensions):
        raise AssertionError("hybrid certificate contains the old private seed extension")
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return spki, public_key


def _storage_entry(object_bytes):
    if not object_bytes.startswith(_MAGIC):
        raise AssertionError("storage object has the wrong magic")
    offset = len(_MAGIC)
    if len(object_bytes) < offset + 32:
        raise AssertionError("storage object has no slot binding")
    binding = object_bytes[offset:offset + 32]
    offset += 32
    entries = []
    while offset < len(object_bytes):
        name_len = object_bytes[offset]
        offset += 1
        end = offset + name_len
        if not name_len or end + 3 > len(object_bytes):
            raise AssertionError("truncated storage entry")
        name = object_bytes[offset:end]
        offset = end
        kind = object_bytes[offset]
        length = int.from_bytes(object_bytes[offset + 1:offset + 3], "big")
        offset += 3
        end = offset + length
        if end > len(object_bytes):
            raise AssertionError("truncated storage value")
        entries.append((name, kind, object_bytes[offset:end]))
        offset = end
    hybrid = [entry for entry in entries if entry[0] == _HYBRID_ENTRY]
    if len(hybrid) != 1:
        raise AssertionError("storage object must contain exactly one hybrid entry")
    if any(name == _HYBRID_ENTRY and kind not in (0, 1) for name, kind, _ in entries):
        raise AssertionError("unsupported hybrid entry kind")
    return binding, hybrid[0]


def check_hybrid_storage(cert_der, object_bytes, pin_policy):
    """Assert hybrid object layout, certificate publicity, and PIN-policy sealing."""
    if not isinstance(cert_der, (bytes, bytearray)) or not isinstance(object_bytes, (bytes, bytearray)):
        raise AssertionError("certificate and object must be bytes")
    policy = str(pin_policy).lower()
    if policy not in {"never", "once", "always"}:
        raise AssertionError("unsupported PIN policy")
    spki, _ = _hybrid_public_key(bytes(cert_der))
    binding, (_, kind, value) = _storage_entry(bytes(object_bytes))
    if binding != sha256(spki).digest():
        raise AssertionError("storage object is bound to a different slot key")
    sealed = kind == 1
    if sealed != (policy != "never"):
        raise AssertionError("storage sealing does not match PIN policy")
    if sealed:
        if len(value) != 12 + _PRIVATE_LENGTH + 16:
            raise AssertionError("sealed hybrid value has an invalid nonce, ciphertext, or tag length")
    elif len(value) != _PRIVATE_LENGTH or not value.startswith(_PRIVATE_PREFIX):
        raise AssertionError("plaintext hybrid value is not an RFC 9935 private key")
    print(f"PASS hybrid storage: policy={policy}, sealed={sealed}, slot binding=matched, certificate=public-only")
