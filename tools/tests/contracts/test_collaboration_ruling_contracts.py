"""Exercise the new collaboration wire branches and their negative boundaries."""
import copy
import unittest

from tools.artifact_lint.core import ARTIFACTS, schema_validator


class CollaborationRulingContractsTest(unittest.TestCase):
    def valid(self, file, pointer, instance):
        return schema_validator(ARTIFACTS / 'schemas' / (file + '.schema.json'), '#' + pointer).is_valid(instance)

    def test_synthesis_compare_slot_is_conditional_and_nullable(self):
        body = {'strand_id': 'ak:strand:' + 'A' * 44,
                'patch': {'tracks.synthesis.content': {'$op': 'unset'}},
                'expected_synthesis_commit_id': None}
        pointer = '/$defs/strand_patch_payload'
        self.assertTrue(self.valid('event-payload', pointer, body))
        missing = copy.deepcopy(body)
        missing.pop('expected_synthesis_commit_id')
        self.assertFalse(self.valid('event-payload', pointer, missing))
        unrelated_missing_cas = {'strand_id': body['strand_id'], 'patch': {'content': {'$op': 'unset'}}}
        self.assertFalse(self.valid('event-payload', pointer, unrelated_missing_cas))
        unrelated = {
            'strand_id': body['strand_id'],
            'expected_commit_id': 'ak:stream_commit:AQ' + 'A' * 42,
            'patch': {'content': {'$op': 'unset'}},
        }
        self.assertTrue(self.valid('event-payload', pointer, unrelated))
        unrelated['expected_synthesis_commit_id'] = None
        self.assertFalse(self.valid('event-payload', pointer, unrelated))

    def test_occurrence_identity_and_cancelled_shape(self):
        pointer = '/$defs/occurrence_override'
        cancelled = {'occurrence_key': '2026-12-06', 'status': 'cancelled'}
        self.assertTrue(self.valid('calendar-event', pointer, cancelled))
        cancelled['start'] = '2026-12-07'
        self.assertFalse(self.valid('calendar-event', pointer, cancelled))
        moved = {'occurrence_key': '2026-12-06', 'status': 'rescheduled',
                 'start': '2026-12-07', 'end': '2026-12-08'}
        self.assertTrue(self.valid('calendar-event', pointer, moved))
        moved.pop('end')
        self.assertFalse(self.valid('calendar-event', pointer, moved))

    def test_moderation_stops_one_published_track_without_remote_unmute(self):
        pointer = '/$defs/call_state_payload/properties/moderation_delta'
        actor = {'kind': 'account', 'account_id': {
            'principal_id': 'ak:did_core:web:alice.example',
            'station_id': 'ak:did_core:web:station.example'}}
        delta = {'operation': 'stop_track', 'actor_id': actor,
                 'endpoint': {'kind': 'device', 'device_id': 'ak:device:01964137-0000-7000-8000-000000000001'},
                 'track_id': 'sfu-audio-1', 'media': 'audio'}
        self.assertTrue(self.valid('event-payload', pointer, delta))
        for field, value in [('operation', 'unmute'), ('media', 'video'), ('track_id', 'ak:call:abc')]:
            with self.subTest(field=field):
                invalid = delta | {field: value}
                self.assertFalse(self.valid('event-payload', pointer, invalid))


if __name__ == '__main__':
    unittest.main()
