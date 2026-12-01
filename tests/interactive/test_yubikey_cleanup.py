"""Mock-only tests for ownership and firmware-specific teardown."""
import hashlib
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

import yubikey_cleanup as cleanup


def snap(cert=b'cert', data=None):
    return hashlib.sha256(cert).digest(), None if data is None else hashlib.sha256(data).digest()


class Cleanup(unittest.TestCase):
    def test_read_cert_der_wraps_der(self):
        with patch.object(cleanup, '_der', return_value=b'cert') as der:
            self.assertEqual(cleanup.read_cert_der('123', 1, 5), b'cert')
        der.assert_called_once_with('123', 'certificates', 1, 5)

    def test_remove_owned_slot_data_imports_dev_null_and_verifies_empty(self):
        owned = snap(data=b'object')
        with patch.object(cleanup, 'owned_snapshot', return_value=owned), \
             patch.object(cleanup, 'authenticated_ykman') as write, \
             patch.object(cleanup, 'read_slot_data', return_value=None) as read:
            cleanup.remove_owned_slot_data('123', 1, 'fixture', owned, 'fakepin', 5, (5, 7, 0))
        write.assert_called_once_with('123', ['objects', 'import', '5FA182', '/dev/null'], 'fakepin', 5)
        read.assert_called_once_with('123', 1, 5)

    def test_remove_owned_slot_data_refuses_changed_slot(self):
        owned = snap(data=b'object')
        with patch.object(cleanup, 'owned_snapshot', return_value=snap(b'changed')), \
             patch.object(cleanup, 'authenticated_ykman') as write:
            with self.assertRaises(AssertionError):
                cleanup.remove_owned_slot_data('123', 1, 'fixture', owned, 'fakepin', 5, (5, 7, 0))
        write.assert_not_called()

    def test_cleanup_clears_owned_object_before_key_and_certificate(self):
        owned = snap(data=b'object')
        after_clear = (owned[0], hashlib.sha256(b'').digest())
        with patch.object(cleanup, 'owned_snapshot', side_effect=[owned, owned, after_clear]), \
             patch.object(cleanup, 'remove_owned_slot_data') as clear, \
             patch.object(cleanup, 'authenticated_ykman') as write, \
             patch.object(cleanup, '_der', return_value=b'cert'), \
             patch.object(cleanup, 'preflight') as verify:
            cleanup.cleanup_owned('123', 9, 'fixture', owned, 'fakepin', 5, (5, 7, 0))
        clear.assert_called_once_with('123', 9, 'fixture', owned, 'fakepin', 5, (5, 7, 0))
        self.assertEqual([c.args[1] for c in write.call_args_list], [
            ['keys', 'delete', '8A'], ['certificates', 'delete', '--no-update-chuid', '8A']])
        verify.assert_called_once()

    def test_old_firmware_deletes_certificate_only(self):
        owned = snap(data=None)
        with patch.object(cleanup, 'owned_snapshot', return_value=owned), \
             patch.object(cleanup, 'authenticated_ykman') as write, patch.object(cleanup, 'preflight') as verify:
            cleanup.cleanup_owned('123', 1, 'fixture', owned, 'fakepin', 5, (5, 6, 0))
        self.assertEqual(write.call_args.args[1], ['certificates', 'delete', '--no-update-chuid', '82'])
        verify.assert_called_once_with('123', [1], 5, (5, 6, 0))

    def test_never_delete_changed_certificate(self):
        owned = snap()
        with patch.object(cleanup, 'owned_snapshot', return_value=snap(b'different')), \
             patch.object(cleanup, 'authenticated_ykman') as write, self.assertRaises(AssertionError):
            cleanup.cleanup_owned('123', 9, 'fixture', owned, 'fakepin', 5, (5, 7, 0))
        write.assert_not_called()

    def test_failed_key_deletion_does_not_hide_occupied_slot(self):
        owned = snap()
        with patch.object(cleanup, 'owned_snapshot', return_value=owned), \
             patch.object(cleanup, 'authenticated_ykman', side_effect=AssertionError('device error')) as write, \
             self.assertRaises(AssertionError):
            cleanup.cleanup_owned('123', 9, 'fixture', owned, 'fakepin', 5, (5, 7, 0))
        self.assertEqual(write.call_count, 1)
        self.assertEqual(write.call_args.args[1], ['keys', 'delete', '8A'])


if __name__ == '__main__':
    unittest.main()
