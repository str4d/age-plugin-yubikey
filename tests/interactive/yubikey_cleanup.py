"""Identify this run's certificates before removing any PIV objects."""
import hashlib
import re
import subprocess

from yubikey_provision import KEY_DELETE_VERSION, preflight, ykman
from yubikey_protocol import check


def _der(serial, kind, slot, timeout):
    p = ykman(['-d', serial, 'piv', kind, 'export', '-F', 'der', f'{0x81 + slot:02X}', '-'], timeout)
    check(p.returncode == 0 and p.stdout, f'cannot verify {kind} in slot {slot}')
    return p.stdout


def openssl(args, data, timeout):
    p = subprocess.run(['openssl', *args], input=data, capture_output=True, timeout=timeout)
    check(p.returncode == 0, 'cannot inspect test certificate')
    return p.stdout


def certificate_subject(cert, timeout):
    return openssl(['x509', '-inform', 'DER', '-noout', '-subject', '-nameopt',
                    'sep_multiline,sname,esc_ctrl,esc_msb'], cert, timeout)


def slot_subject(serial, slot, timeout):
    return certificate_subject(_der(serial, 'certificates', slot, timeout), timeout)


def owned_snapshot(serial, slot, name, timeout, version):
    cert = _der(serial, 'certificates', slot, timeout)
    subject = certificate_subject(cert, timeout)
    check(re.findall(rb'^\s*CN\s*=\s*(.*?)\s*$', subject, re.M) == [name.encode()],
          f'slot {slot}: certificate does not have this run\'s name; refusing modification')
    if version >= KEY_DELETE_VERSION:
        pem = openssl(['x509', '-inform', 'DER', '-noout', '-pubkey'], cert, timeout)
        spki = openssl(['pkey', '-pubin', '-outform', 'DER'], pem, timeout)
        check(spki == _der(serial, 'keys', slot, timeout),
              f'slot {slot}: hardware public key and test certificate disagree')
    return hashlib.sha256(cert).digest()


def authenticated_ykman(serial, args, pin, timeout):
    import pexpect
    child = pexpect.spawn('ykman', ['-d', serial, 'piv', *args], encoding='utf-8',
                          echo=False, timeout=timeout)
    try:
        # ykman 5.9.x _prompt_pin uses click.prompt("Enter PIN"). Never answer a retry.
        child.expect_exact('Enter PIN:')
        child.sendline(pin)
        child.expect(pexpect.EOF)
        child.close()
        check(child.exitstatus == 0, f'ykman {args[0]} {args[1]} failed')
    except (pexpect.TIMEOUT, pexpect.EOF):
        raise AssertionError('unexpected ykman authentication dialogue') from None
    finally:
        child.close(force=True)


def cleanup_owned(serial, slot, name, fingerprint, pin, timeout, version):
    current = owned_snapshot(serial, slot, name, timeout, version)
    check(current == fingerprint, f'slot {slot} changed; refusing cleanup')
    address = f'{0x81 + slot:02X}'
    if version >= KEY_DELETE_VERSION:
        authenticated_ykman(serial, ['keys', 'delete', address], pin, timeout)
        # If key deletion fails, retain the certificate rather than hiding the slot.
        check(hashlib.sha256(_der(serial, 'certificates', slot, timeout)).digest() == fingerprint,
              f'slot {slot}: certificate changed during cleanup')
    authenticated_ykman(serial, ['certificates', 'delete', '--no-update-chuid', address], pin, timeout)
    preflight(serial, [slot], timeout, version)
