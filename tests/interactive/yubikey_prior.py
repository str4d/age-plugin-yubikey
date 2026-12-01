"""Identify main's retired certificate-seed format without relying on the binary under test."""
from hashlib import sha256

from bech32 import bech32_encode, convertbits
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem

from yubikey_protocol import check


def old_hybrid_identity(cert_der, serial, slot):
    cert = x509.load_der_x509_certificate(cert_der)
    try:
        extension = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.3.6.1.4.1.64829.1.1'))
    except x509.ExtensionNotFound:
        return None
    seed = extension.value.value
    check(extension.critical and len(seed) == 66 and seed.startswith(b'\x04\x40'),
          'invalid prior hybrid seed extension')
    pq = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed[2:]).public_key().public_bytes_raw()
    point = cert.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    stub = int(serial).to_bytes(4, 'little') + bytes([0x81 + slot]) + sha256(point).digest()[:4]
    return (bech32_encode('age-plugin-yubikey-', convertbits(stub, 8, 5)).upper(),
            bech32_encode('age1tagpq', convertbits(pq + point, 8, 5)))
