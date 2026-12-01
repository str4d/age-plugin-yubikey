"""Test the default schedule and its cleanup on failure, without a token."""
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest
from argparse import ArgumentTypeError
from unittest.mock import Mock, patch

import yubikey_surface as surface
from yubikey_protocol import _decode_identity, _encode_identity, check_labels, old_identity_stub


class LabelTests(unittest.TestCase):
    def test_only_hybrid_stanzas_use_postquantum_label(self):
        for kind in ('piv-p256', 'p256tag', 'p256tagv2', 'mlkem768p256tag', 'mlkem768p256tagv2'):
            expected = ['postquantum'] if kind.startswith('mlkem768') else []
            with self.subTest(kind=kind):
                check_labels(kind, expected)
                with self.assertRaises(AssertionError):
                    check_labels(kind, [] if expected else ['postquantum'])


class SlotArgumentTests(unittest.TestCase):
    def test_single_or_comma_separated_slots(self):
        self.assertEqual(surface.parse_empty_slots('4'), [4])
        self.assertEqual(surface.parse_empty_slots('20,1,5'), [20, 1, 5])

    def test_invalid_slots(self):
        for value in ('', ',4', '4,', '4,,5', '4 5', '4,x', '4,4', '0', '21'):
            with self.subTest(value=value), self.assertRaises(ArgumentTypeError):
                surface.parse_empty_slots(value)


class StubFormatTests(unittest.TestCase):
    def test_saved_stub_must_match_current_or_legacy_encoding(self):
        current = _encode_identity('age-plugin-yubikey-', bytes.fromhex(
            '785634120601') + bytes(range(0x10, 0x30)))
        legacy = old_identity_stub(current, 'tag')
        surface.check_saved_stub(current, current, 'tag')
        surface.check_saved_stub(legacy, current, 'tag')
        other = _encode_identity('age-plugin-yubikey-', bytes.fromhex(
            '785634120601') + bytes(range(0x20, 0x40)))
        with self.assertRaisesRegex(AssertionError, 'no longer matches'):
            surface.check_saved_stub(other, current, 'tag')

    def test_old_and_separate_v2_stub_formats(self):
        serial_slot = bytes.fromhex('7856341206')
        tag_digest = bytes(range(0x10, 0x30))
        hybrid_digest = bytes(range(0x40, 0x60))
        hybrid_v1_tag = bytes.fromhex('a1b2c3d4')
        for payload, kind, expected_old in (
                (serial_slot + b'\x01' + tag_digest, 'tag', serial_slot + tag_digest[:4]),
                (serial_slot + b'\x02' + hybrid_digest + hybrid_v1_tag, 'tagpq',
                 serial_slot + hybrid_v1_tag)):
            with self.subTest(kind=kind):
                current = _encode_identity('age-plugin-yubikey-', payload)
                self.assertEqual(_decode_identity(current)[1], payload)
                old = old_identity_stub(current, kind)
                old_payload = _decode_identity(old)[1]
                self.assertEqual(len(old_payload), 9)
                self.assertEqual(old_payload, expected_old)


class LegacyCommentTests(unittest.TestCase):
    def test_nonhybrid_keys_on_either_side_of_the_version_boundary(self):
        recipient = 'age1tag1test'
        legacy = 'age1yubikey1test'
        comment = '# Legacy recipient: ' + legacy
        for marker, required in [('0.5.1', True), ('0.6.0', False), ('0.10.0', False), ('1.0.0', False)]:
            subject = f'subject=\n    O=age-plugin-yubikey\n    OU={marker}\n'.encode()
            with self.subTest(marker=marker):
                output = comment if required else ''
                self.assertEqual(surface.check_legacy_comment(subject, recipient, output, output),
                                 legacy if required else None)
                with self.assertRaises(AssertionError):
                    surface.check_legacy_comment(subject, recipient, output, '' if required else comment)

    def test_hybrid_and_external_keys_never_display_the_comment(self):
        for recipient, org in [('age1tagpq1test', 'age-plugin-yubikey'), ('age1tag1test', 'external')]:
            subject = f'subject=\n    O={org}\n    OU=0.5.1\n'.encode()
            with self.subTest(recipient=recipient, org=org):
                self.assertIsNone(surface.check_legacy_comment(subject, recipient, ''))
                with self.assertRaises(AssertionError):
                    surface.check_legacy_comment(subject, recipient, '# Legacy recipient: age1yubikey1test')

    def test_legacy_recipient_must_agree_across_outputs(self):
        subject = b'subject=\n    O=age-plugin-yubikey\n    OU=0.5.1\n'
        line = '# Legacy recipient: age1yubikey1test'
        for bad in [line + '\n' + line, line + 'other', '# Legacy recipient:', '# Legacy recipient: age1tag1test']:
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                surface.check_legacy_comment(subject, 'age1tag1test', line, bad)


class SuiteTests(unittest.TestCase):
    def test_partial_replacement_reports_generation_and_cleanup_failure(self):
        suite = surface.Suite('plugin', '123', 'fakepin', 2, (5, 7, 1))
        with patch('yubikey_surface.preflight'), \
             patch('yubikey_provision.has_certificate_object', return_value=True), \
             patch('yubikey_surface.cleanup_owned') as cleanup, \
             self.assertRaises(RuntimeError) as caught:
            with suite.track(2):
                suite.owned[2] = ('cli', b'old fingerprint')
                suite.pending[2] = 'force'
                raise AssertionError('generation failed after the signing PIN')
        self.assertEqual(str(caught.exception), 'generation failed after the signing PIN\n'
                         'CLEANUP FAILED (slot 2): slot 2: interrupted generation left data '
                         'without a committed ownership snapshot')
        cleanup.assert_not_called()

    def test_round_trip_uses_saved_legacy_stub_for_decryption(self):
        current = _encode_identity('age-plugin-yubikey-', bytes.fromhex(
            '785634120601') + bytes(range(0x10, 0x30)))
        saved = old_identity_stub(current, 'tag')
        identity = '# PIN policy: Never\n# Touch policy: Never\n'
        record = (identity, identity, current, 'age1tag1test')
        with patch.object(surface, 'slot_subject', return_value=b''), \
             patch.object(surface, 'exercise') as exercise:
            suite = surface.Suite('plugin', '123', 'pin', 2, (5, 6, 0))
            suite.round_trip(4, record)
        self.assertEqual(exercise.call_args.args[2], saved)

    def run_schedule(self, slots, *, fail_at=None):
        opts = SimpleNamespace(serial='123', timeout=2, empty_slot=slots, prior_identity=None)
        events = []
        def create(test, slot, case, policy, touch, **kwargs):
            events.append((case, slot))
            test.owned[slot] = (case, b'fp')
            if case == fail_at:
                raise RuntimeError('simulated device failure')
            return (f'# Name: {case}', 'listing', 'stub', 'recipient')
        with patch('yubikey_surface.preflight_device', return_value=(5, 6, 0)), \
             patch('yubikey_surface.preflight'), patch('yubikey_surface.first_free_slot', return_value=slots[0]), \
             patch.object(surface.Suite, 'create', new=create), \
             patch.object(surface.Suite, 'missing_hybrid_data', side_effect=lambda s, _: events.append(('missing', s))), \
             patch.object(surface.Suite, 'external_certificate', side_effect=lambda s, _: events.append(('external', s))), \
             patch.object(surface.Suite, 'read'), patch.object(surface.Suite, 'check_lists'), \
             patch.object(surface.Suite, 'round_trip', side_effect=lambda s, _: events.append(('decrypt', s))), \
             patch('yubikey_surface.cleanup_owned', side_effect=lambda _, s, *args: events.append(('clean', s))), \
             patch.dict('sys.modules', {'yubikey_tui': Mock()}), redirect_stdout(StringIO()):
            if fail_at:
                with self.assertRaisesRegex(RuntimeError, 'simulated device failure'):
                    surface.hardware('plugin', opts, 'fakepin')
            else:
                surface.hardware('plugin', opts, 'fakepin')
        return events

    def test_one_slot_runs_every_creation_case(self):
        self.assertEqual(self.run_schedule([4]), [('cli', 4), ('sealed-replacement', 4), ('missing', 4),
                                                 ('force', 4), ('external', 4), ('clean', 4),
                                                 ('wizard', 4), ('clean', 4)])

    def test_first_slot_cleaned_if_replacement_fails(self):
        self.assertEqual(self.run_schedule([4], fail_at='sealed-replacement'),
                         [('cli', 4), ('sealed-replacement', 4), ('clean', 4)])

    def test_two_slots_cleaned_even_if_wizard_fails(self):
        self.assertEqual(self.run_schedule([4, 5], fail_at='wizard'), [('cli', 4), ('sealed-replacement', 4),
                         ('second-sealed', 5), ('decrypt', 4), ('clean', 5), ('missing', 4),
                         ('force', 4), ('external', 4), ('wizard', 5), ('clean', 5), ('clean', 4)])
