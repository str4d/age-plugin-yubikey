"""Slot occupancy and device preflight without a token."""
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

from yubikey_provision import first_free_slot, preflight, preflight_device, read_slot_data


def result(status=0, stdout=b'', stderr=b''):
    return CompletedProcess([], status, stdout, stderr)


OLD = (5, 4, 0)
NEW = (5, 7, 0)
ABSENT = result(1, stderr=b'ERROR: No data found.\n')
CERT = result(stdout=b'-----BEGIN CERTIFICATE-----\n')


class WriteGates(unittest.TestCase):
    def test_slot_data_reader_uses_slot_bound_object_and_distinguishes_absence(self):
        with patch('yubikey_provision.ykman', return_value=result(stdout=b'secret')) as cmd:
            self.assertEqual(read_slot_data('123', 1, 5), b'secret')
            cmd.assert_called_once_with(['-d', '123', 'piv', 'objects', 'export', '5FA182', '-'], 5)
        with patch('yubikey_provision.ykman', return_value=ABSENT):
            self.assertIsNone(read_slot_data('123', 1, 5))
        with patch('yubikey_provision.ykman', return_value=result(1, stderr=b'ERROR: Failed to connect')):
            with self.assertRaises(AssertionError):
                read_slot_data('123', 1, 5)

    def test_old_firmware_requires_both_slot_object_and_certificate_absence(self):
        with patch('yubikey_provision.ykman', return_value=ABSENT) as cmd:
            preflight('123', [9], 5, OLD)
            self.assertEqual(cmd.call_args_list[0].args[0], ['-d', '123', 'piv', 'objects', 'export', '5FA18A', '-'])
            self.assertEqual(cmd.call_args_list[1].args[0], ['-d', '123', 'piv', 'objects', 'export', '5FC115', '-'])
        for response in (result(), result(stdout=b'not DER'), result(1, stderr=b'ERROR: Failed to connect')):
            with self.subTest(response=response), patch('yubikey_provision.ykman', return_value=response):
                with self.assertRaises(AssertionError):
                    preflight('123', [9], 5, OLD)

    def test_new_firmware_refuses_orphan_key(self):
        for key in (result(stdout=b'Key slot: 8A'), result(1, stderr=b'Failed to connect')):
            with patch('yubikey_provision.ykman', side_effect=[ABSENT, ABSENT, key]), self.assertRaises(AssertionError):
                preflight('123', [9], 5, NEW)
        with patch('yubikey_provision.ykman', side_effect=[ABSENT, ABSENT, result(1, stderr=b'ERROR: No key stored in slot 8A (RETIRED9).')]):
            preflight('123', [9], 5, NEW)

    def test_implicit_generation_respects_allowlist_and_malformed_prefix(self):
        with patch('yubikey_provision.ykman', side_effect=[result(stdout=b'object'), CERT, ABSENT, ABSENT, ABSENT]):
            self.assertEqual(first_free_slot('123', [2], 5, OLD), 2)
        with patch('yubikey_provision.ykman', return_value=ABSENT):
            self.assertIsNone(first_free_slot('123', [2], 5, OLD))
        with patch('yubikey_provision.ykman', side_effect=[result(stdout=b'invalid'), result(1)]):
            self.assertIsNone(first_free_slot('123', [2], 5, OLD))

    def test_supported_protected_management_keys(self):
        info = (b'PIV version: 5.7.0\nPIN tries remaining: 3/3\nManagement key algorithm: %s\n'
                b'Management key is stored on the YubiKey, protected by PIN.\n')
        for algorithm in (b'TDES', b'AES128', b'AES192', b'AES256'):
            with self.subTest(algorithm=algorithm), patch('yubikey_provision.ykman', side_effect=[
                result(stdout=b'123'), result(stdout=info % algorithm),
            ]):
                self.assertEqual(preflight_device('123', 5), NEW)

        protected = info % b'AES192'
        for invalid in (info % b'AES512', protected.split(b'Management key is stored')[0],
                        protected + b'WARNING: Using default Management key!',
                        protected + b'WARNING: Using default PIN!'):
            with self.subTest(info=invalid), patch('yubikey_provision.ykman', side_effect=[
                result(stdout=b'123'), result(stdout=invalid),
            ]), self.assertRaisesRegex(AssertionError, 'management key'):
                preflight_device('123', 5)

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
