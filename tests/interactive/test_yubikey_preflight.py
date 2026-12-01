"""Slot occupancy and device preflight without a token."""
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

from yubikey_provision import first_free_slot, preflight, preflight_device


def result(status=0, stdout=b'', stderr=b''):
    return CompletedProcess([], status, stdout, stderr)


OLD = (5, 4, 0)
NEW = (5, 7, 0)
ABSENT = result(1, stderr=b'ERROR: No data found.\n')
CERT = result(stdout=b'-----BEGIN CERTIFICATE-----\n')


class WriteGates(unittest.TestCase):
    def test_old_firmware_only_considers_certificate_presence(self):
        with patch('yubikey_provision.ykman', return_value=ABSENT) as cmd:
            preflight('123', [9], 5, OLD)
            cmd.assert_called_once_with(['-d', '123', 'piv', 'objects', 'export', '5FC115', '-'], 5)
        for response in (result(), result(stdout=b'not DER'), result(1, stderr=b'ERROR: Failed to connect')):
            with self.subTest(response=response), patch('yubikey_provision.ykman', return_value=response):
                with self.assertRaises(AssertionError):
                    preflight('123', [9], 5, OLD)

    def test_new_firmware_refuses_orphan_key(self):
        for key in (result(stdout=b'Key slot: 8A'), result(1, stderr=b'Failed to connect')):
            with patch('yubikey_provision.ykman', side_effect=[ABSENT, key]), self.assertRaises(AssertionError):
                preflight('123', [9], 5, NEW)
        with patch('yubikey_provision.ykman', side_effect=[ABSENT, result(1, stderr=b'ERROR: No key stored in slot 8A (RETIRED9).')]):
            preflight('123', [9], 5, NEW)

    def test_implicit_generation_respects_allowlist_and_malformed_prefix(self):
        with patch('yubikey_provision.ykman', side_effect=[result(stdout=b'object'), CERT, ABSENT, ABSENT]):
            self.assertEqual(first_free_slot('123', [2], 5, OLD), 2)
        with patch('yubikey_provision.ykman', return_value=ABSENT):
            self.assertIsNone(first_free_slot('123', [2], 5, OLD))
        with patch('yubikey_provision.ykman', side_effect=[result(stdout=b'invalid'), result(1)]):
            self.assertIsNone(first_free_slot('123', [2], 5, OLD))

    def test_old_and_new_retry_counts_and_serial_guard(self):
        info = (b'PIV version: 5.4.0\nManagement key algorithm: TDES\n'
                b'Management key is stored on the YubiKey, protected by PIN.\nPIN tries remaining: ')
        for count in (b'3', b'3/3'):
            with patch('yubikey_provision.ykman', side_effect=[result(stdout=b'123'),result(stdout=info+count)]):
                self.assertEqual(preflight_device('123', 5), OLD)
        with patch('yubikey_provision.ykman', return_value=result(stdout=b'123\n456')), self.assertRaises(AssertionError):
            preflight_device('123', 5)
        with patch('yubikey_provision.ykman', side_effect=[result(stdout=b'123'),result(stdout=info+b'1/3')]), self.assertRaises(AssertionError):
            preflight_device('123', 5)
