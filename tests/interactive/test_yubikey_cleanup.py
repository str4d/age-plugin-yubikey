"""Mock-only tests for ownership and firmware-specific teardown."""
import hashlib
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

import yubikey_cleanup as cleanup


class Cleanup(unittest.TestCase):
    def test_old_firmware_does_not_read_or_delete_the_key(self):
        with patch.object(cleanup, 'owned_snapshot', return_value=b'fingerprint') as snap, \
             patch.object(cleanup, 'authenticated_ykman') as write, patch.object(cleanup, 'preflight') as verify:
            cleanup.cleanup_owned('123', 1, 'fixture', b'fingerprint', 'fakepin', 5, (5, 6, 0))
        snap.assert_called_once()
        self.assertEqual(write.call_args.args[1], ['certificates', 'delete', '--no-update-chuid', '82'])
        verify.assert_called_once_with('123', [1], 5, (5, 6, 0))

    def test_modern_firmware_deletes_key_then_certificate(self):
        fp = hashlib.sha256(b'cert').digest()
        with patch.object(cleanup, 'owned_snapshot', return_value=fp), \
             patch.object(cleanup, 'authenticated_ykman') as write, patch.object(cleanup, '_der', return_value=b'cert'), \
             patch.object(cleanup, 'preflight') as verify:
            cleanup.cleanup_owned('123', 9, 'fixture', fp, 'fakepin', 5, (5, 7, 0))
        self.assertEqual([c.args[1] for c in write.call_args_list], [
            ['keys', 'delete', '8A'], ['certificates', 'delete', '--no-update-chuid', '8A']])
        verify.assert_called_once()

    def test_never_delete_changed_or_unreadable_certificate(self):
        with patch.object(cleanup, 'owned_snapshot', return_value=b'different'), \
             patch.object(cleanup, 'authenticated_ykman') as write, self.assertRaises(AssertionError):
            cleanup.cleanup_owned('123', 9, 'fixture', b'original', 'fakepin', 5, (5, 7, 0))
        write.assert_not_called()
        with patch.object(cleanup, 'ykman', return_value=CompletedProcess([], 1, b'', b'')), \
             patch.object(cleanup, 'authenticated_ykman') as write, self.assertRaises(AssertionError):
            cleanup.cleanup_owned('123', 9, 'fixture', b'original', 'fakepin', 5, (5, 4, 0))
        write.assert_not_called()

    def test_failed_key_deletion_does_not_hide_occupied_slot(self):
        with patch.object(cleanup, 'owned_snapshot', return_value=b'fp'), \
             patch.object(cleanup, 'authenticated_ykman', side_effect=AssertionError('device error')) as write, \
             self.assertRaises(AssertionError):
            cleanup.cleanup_owned('123', 9, 'fixture', b'fp', 'fakepin', 5, (5, 7, 0))
        self.assertEqual(write.call_count, 1)
        self.assertEqual(write.call_args.args[1], ['keys', 'delete', '8A'])
