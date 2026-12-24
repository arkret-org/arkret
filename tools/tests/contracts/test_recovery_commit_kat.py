"""Adversarial cryptographic/semantic single-submit Recovery regressions."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.generators.lib.recovery_commit_kat import END, FIXTURE, admit, digest, issue_completion, make_completion_request, resign_receipt, specimen
import tools.generators.lib.recovery_commit_kat as recovery_commit_kat
class RecoveryCommitKatTests(unittest.TestCase):
    def setUp(self):
        self.receipt, self.qualified = specimen()

    def test_recovery_digest_uses_utf16_property_order(self):
        expected = '{"\U00010000":2,"\ue000":1}'.encode('utf-8')
        self.assertEqual(
            digest({'\ue000': 1, '\U00010000': 2}),
            'sha256:' + hashlib.sha256(expected).hexdigest(),
        )

    def test_regeneration_is_byte_exact_and_assertions_are_unique(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / FIXTURE.name
            fixture.write_bytes(FIXTURE.read_bytes())
            approval = 'approval-signature-kat-fixture.json'
            (fixture.parent / approval).write_bytes((FIXTURE.parent / approval).read_bytes())
            with patch.object(recovery_commit_kat, 'FIXTURE', fixture):
                recovery_commit_kat.regenerate()
                first = fixture.read_bytes()
                recovery_commit_kat.regenerate()
                self.assertEqual(first, fixture.read_bytes())
                assertions = json.loads(first)['assertions']
                self.assertEqual(len(assertions), len(set(assertions)))

    def reject(self, change_receipt=None, change_qualified=None, resign=True):
        receipt, qualified = copy.deepcopy(self.receipt), copy.deepcopy(self.qualified)
        if change_receipt:
            change_receipt(receipt)
        if change_qualified:
            change_qualified(qualified)
        if resign:
            resign_receipt(receipt)
        ledger = {}
        with self.assertRaises((ValueError, InvalidSignature, KeyError)):
            admit(receipt, qualified, ledger)
        self.assertEqual(ledger, {})

    def test_candidate_need_not_already_be_authorized(self):
        self.assertFalse(self.qualified['candidate_already_authorized'])
        result = admit(self.receipt, self.qualified, {})
        self.assertTrue(self.qualified['candidate_already_authorized'])
        refs = result['completion_attestation']
        self.assertNotEqual(refs['reanchor_event_ref']['commit_id'], refs['device_authorization_event_ref']['commit_id'])
        self.assertEqual(refs['reanchor_event_ref']['stream_position'] + 1, refs['device_authorization_event_ref']['stream_position'])

    def test_response_loss_replay_after_original_window(self):
        ledger = {}
        first = admit(self.receipt, self.qualified, ledger)
        self.qualified['now'] = END
        self.qualified['grant_active'] = False
        self.assertEqual(admit(self.receipt, self.qualified, ledger), first)
        self.assertEqual(len(ledger), 1)

    def test_same_id_changed_full_receipt_is_conflict(self):
        ledger = {}
        admit(self.receipt, self.qualified, ledger)
        changed = copy.deepcopy(self.receipt)
        changed['welcome_count'] += 1
        resign_receipt(changed)
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            admit(changed, self.qualified, ledger)

    def test_known_receipt_does_not_authorize_result_read(self):
        ledger = {}
        admit(self.receipt, self.qualified, ledger)
        self.qualified['current_reader_authorized'] = False
        with self.assertRaisesRegex(ValueError, 'current_exact_result_reader'):
            admit(self.receipt, self.qualified, ledger)

    def test_wrong_candidate_signature(self):
        self.reject(lambda receipt: receipt['signature_proof'].update(signature='A' * 86), resign=False)

    def test_wrong_candidate_method(self):
        self.reject(change_qualified=lambda q: q.update(candidate_method='did:web:wrong.example#key'))

    def test_same_principal_wrong_station(self):
        self.reject(lambda r: r['account_id'].update(station_id='ak:did_core:web:other.example'))

    def test_wrong_issuer_scoped_grant_reference(self):
        self.reject(lambda r: r['session_grant_ref'].update(issuer_id='ak:did_core:web:other.example'))

    def test_wrong_jkt(self):
        self.reject(lambda r: r.update(session_grant_cnf_jkt='B' * 43))

    def test_wrong_session(self):
        self.reject(lambda r: r.update(recovery_session_id='ak:recovery_session:019ba000-0000-7000-8000-000000000099'))

    def test_wrong_policy(self):
        self.reject(lambda r: r.update(policy_revision=2))

    def test_revoked_policy(self):
        self.reject(change_qualified=lambda q: q.update(policy_active=False))

    def test_unverified_session(self):
        self.reject(change_qualified=lambda q: q.update(session_verified=False))

    def test_session_already_consumed_by_other_request(self):
        self.reject(change_qualified=lambda q: q.update(session_consumed=True))

    def test_expired_before_first_acceptance(self):
        self.reject(change_qualified=lambda q: q.update(now=END))

    def test_receipt_cannot_widen_source_deadline(self):
        self.reject(lambda r: r.update(expires_at='2026-11-14T12:16:00.000Z'))

    def test_generation_advanced(self):
        self.reject(change_qualified=lambda q: q.update(current_generation=2))

    def test_non_successor_generation(self):
        self.reject(lambda r: r.update(new_device_generation=3))

    def test_stale_head(self):
        self.reject(lambda r: r['recovery_unit'].update(predecessor_commit_id='ak:stream_commit:wrong'))

    def test_swapped_submission_slots(self):
        self.reject(lambda r: r['recovery_unit']['events'].reverse())

    def test_missing_slot(self):
        self.reject(lambda r: r['recovery_unit']['events'].pop())

    def test_changed_signed_event(self):
        self.reject(lambda r: r['recovery_unit']['events'][1]['event']['payload'].update(authorized_device_generation=3))

    def test_signed_receipt_cannot_wrap_jose_input_in_a_raw_event_signature(self):
        kat = recovery_commit_kat
        candidate = Ed25519PrivateKey.from_private_bytes(kat.SEED)
        for index in range(2):
            with self.subTest(slot=index):
                receipt = copy.deepcopy(self.receipt)
                event = receipt['recovery_unit']['events'][index]['event']
                proof = event['producer_proof']
                body = {k: v for k, v in event.items() if k not in ('event_id', 'producer_proof')}
                binding = dict(context='ak.event_proof.v1', event_digest=digest(body),
                               actor_id=event['actor_id'], verification_method=proof['verification_method'],
                               created_at=proof['created_at'])
                candidate.public_key().verify(kat.unb64(proof['signature']), b"ak.event_proof.v1\n" + kat.jcs(binding))
                protected = kat.b64u(kat.jcs({'alg': 'Ed25519'}))
                legacy = (protected + '.' + kat.b64u(kat.jcs(binding))).encode()
                proof['signature'] = kat.b64u(candidate.sign(legacy))
                resign_receipt(receipt)
                ledger = {}
                with self.assertRaises(InvalidSignature):
                    admit(receipt, self.qualified, ledger)
                self.assertEqual(ledger, {})

    def test_generic_approval_is_inapplicable_even_with_a_valid_receipt_signature(self):
        approvals = json.loads((FIXTURE.parent / 'approval-signature-kat-fixture.json').read_text(encoding='utf-8'))
        approval = approvals['vectors'][0]['approval_signature']
        for index in range(2):
            with self.subTest(slot=index):
                self.reject(lambda r: r['recovery_unit']['events'][index].update(approval_signatures=[approval]))


class RecoveryCompletionIssuerTests(unittest.TestCase):
    def setUp(self):
        self.receipt, candidate = specimen()
        self.completion = admit(self.receipt, candidate, {})['completion_attestation']
        self.request, self.fresh = make_completion_request(self.receipt)

    def reject(self, request_change=None, input_change=None, completion_change=None):
        request, fresh, completion = copy.deepcopy(self.request), copy.deepcopy(self.fresh), copy.deepcopy(self.completion)
        if request_change:
            request_change(request)
        if input_change:
            input_change(fresh)
        if completion_change:
            completion_change(completion)
        ledger = {}
        with self.assertRaises((ValueError, InvalidSignature, KeyError)):
            issue_completion(request, completion, fresh, ledger)
        self.assertEqual(ledger, {})
        self.assertEqual(fresh['account_state'], 'deactivated')

    def test_deactivated_after_lost_pcr_response_and_recovery_grant_expiry(self):
        request, fresh = make_completion_request(self.receipt, now='2026-11-14T12:16:00.000Z')
        self.assertLess(self.receipt['expires_at'], fresh['now'])
        self.assertNotEqual(self.receipt['session_grant_cnf_jkt'], fresh['holder_jkt'])
        outcome = issue_completion(request, self.completion, fresh, {})
        self.assertEqual(fresh['account_state'], 'active')
        self.assertEqual(outcome['transaction_id'], self.receipt['transaction_id'])

    def test_replay_keeps_original_outcome_after_body_proof_window(self):
        ledger = {}
        first = issue_completion(self.request, self.completion, self.fresh, ledger)
        self.fresh.update(now='2026-11-14T12:06:00.000Z', handoff_digest='sha256:' + '44' * 32)
        self.assertEqual(issue_completion(self.request, None, self.fresh, ledger), first)
        self.assertEqual(len(ledger), 1)

    def test_only_old_receipt_without_fresh_device_proof_is_insufficient(self):
        self.reject(lambda request: request['accepted_device_possession_proof'].update(signature='A' * 86))

    def test_new_holder_not_authorized_by_device(self):
        self.reject(input_change=lambda fresh: fresh.update(holder_jkt='A' * 43))

    def test_changed_completion_intent_invalidates_original_device_proof(self):
        self.reject(lambda request: request['initial_session'].update(audience_id='ak:did_core:web:other.example'))

    def test_wrong_handoff_cannot_use_current_proof(self):
        self.reject(input_change=lambda fresh: fresh.update(handoff_digest='sha256:' + '55' * 32))

    def test_unaccepted_pcr_result_does_not_issue(self):
        with self.assertRaisesRegex(ValueError, 'native_completion_unavailable'):
            issue_completion(self.request, None, self.fresh, {})
        self.assertEqual(self.fresh['account_state'], 'deactivated')

    def test_wrong_native_signature(self):
        self.reject(completion_change=lambda c: c['signature_proof'].update(signature='A' * 86))

    def test_replaced_generation_does_not_restore_current_rights(self):
        self.reject(input_change=lambda fresh: fresh.update(current_generation=3))

    def test_current_device_revocation_blocks_completion(self):
        self.reject(input_change=lambda fresh: fresh.update(current_device_active=False))

    def test_self_reported_request_digest_is_not_a_wire_field(self):
        changed = dict(self.request, canonical_request_digest=digest(self.request))
        ledger = {}
        with self.assertRaisesRegex(ValueError, 'completion_request_shape'):
            issue_completion(changed, self.completion, self.fresh, ledger)
        self.assertFalse(ledger)

    def test_same_transaction_changed_request_id_cannot_issue_twice(self):
        ledger = {}
        issue_completion(self.request, self.completion, self.fresh, ledger)
        changed = copy.deepcopy(self.request)
        changed['accepted_device_possession_proof']['request_id'] = 'ak:request:019ba000-0000-7000-8000-000000000099'
        with self.assertRaisesRegex(ValueError, 'duplicate_conflict'):
            issue_completion(changed, self.completion, self.fresh, ledger)
        self.assertEqual(len(ledger), 1)

    def test_terminal_issuer_successor_is_not_reissued(self):
        ledger = {}
        issue_completion(self.request, self.completion, self.fresh, ledger)
        next(iter(ledger.values()))['state'] = 'superseded'
        with self.assertRaisesRegex(ValueError, 'session_grant_replay_terminal'):
            issue_completion(self.request, None, self.fresh, ledger)

    def test_expired_issuer_successor_is_not_reissued(self):
        ledger = {}
        issue_completion(self.request, self.completion, self.fresh, ledger)
        self.fresh['now'] = '2026-11-14T13:00:00.000Z'
        with self.assertRaisesRegex(ValueError, 'session_grant_replay_expired'):
            issue_completion(self.request, None, self.fresh, ledger)


class PolicyRevisionAndTagContractTests(unittest.TestCase):
    def setUp(self):
        self.receipt, self.qualified = specimen()

    def test_recovery_policy_revision_exact_match_and_cross_object_mismatch(self):
        # Exact match succeeds.
        outcome = admit(copy.deepcopy(self.receipt), copy.deepcopy(self.qualified), {})
        self.assertEqual(outcome['recovery_receipt']['policy_revision'], 1)

        # Rollback / revision mismatch on receipt fails closed.
        changed = copy.deepcopy(self.receipt)
        changed['policy_revision'] = 2
        resign_receipt(changed)
        with self.assertRaisesRegex(ValueError, 'recovery_evidence_unbound:policy_revision'):
            admit(changed, copy.deepcopy(self.qualified), {})

        # Cross-object same revision number (different policy_id, same policy_revision=1) fails closed.
        cross_obj = copy.deepcopy(self.receipt)
        cross_obj['policy_id'] = 'ak:policy:019ba000-0000-7000-8000-000000000099'
        resign_receipt(cross_obj)
        with self.assertRaisesRegex(ValueError, 'recovery_evidence_unbound:policy_id'):
            admit(cross_obj, copy.deepcopy(self.qualified), {})

        # Mismatch between receipt.policy_revision and reanchor.recovery_policy_revision fails closed.
        reanchor_mismatch = copy.deepcopy(self.receipt)
        reanchor_ev = reanchor_mismatch['recovery_unit']['events'][0]['event']
        reanchor_ev['payload']['recovery_policy_revision'] = 2
        reanchor_mismatch['recovery_unit']['events'][0]['event'] = recovery_commit_kat.signed_event(
            'ak.device.reanchor', reanchor_ev['payload']
        )
        resign_receipt(reanchor_mismatch)
        with self.assertRaisesRegex(ValueError, 'reanchor_binding'):
            admit(reanchor_mismatch, copy.deepcopy(self.qualified), {})

    def test_monotonic_revision_across_new_policy_id_replacement(self):
        def accept_publish(history, account_key, policy_id, policy_revision, supersedes_id):
            prev = history.get(account_key)
            if prev is None:
                if policy_revision != 1 or supersedes_id is not None:
                    raise ValueError('recovery_policy_genesis_not_v1')
            else:
                prev_id, prev_rev = prev
                if supersedes_id != prev_id:
                    raise ValueError('recovery_policy_supersedes_invalid')
                if not isinstance(policy_revision, int) or isinstance(policy_revision, bool) or policy_revision <= prev_rev:
                    raise ValueError('recovery_policy_revision_not_monotonic')
            history[account_key] = (policy_id, policy_revision)

        history = {}
        acct = ('ak:did_core:webvh:alice', 'ak:did_core:web:station.example')
        p1 = 'ak:policy:019ba000-0000-7000-8000-000000000010'
        p2 = 'ak:policy:019ba000-0000-7000-8000-000000000011'
        p3 = 'ak:policy:019ba000-0000-7000-8000-000000000012'

        accept_publish(history, acct, p1, 1, None)
        # Replacing with a new policy_id cannot reset revision to 1 or roll back.
        with self.assertRaisesRegex(ValueError, 'recovery_policy_revision_not_monotonic'):
            accept_publish(history, acct, p2, 1, p1)
        accept_publish(history, acct, p2, 2, p1)
        with self.assertRaisesRegex(ValueError, 'recovery_policy_revision_not_monotonic'):
            accept_publish(history, acct, p3, 2, p2)
        accept_publish(history, acct, p3, 3, p2)

    def test_schema_rejects_legacy_field_names_and_wrong_types(self):
        from tools.artifact_lint.core import ARTIFACTS, schema_validator

        # Recovery policy ref rejects legacy policy_version and non-integer types.
        ref_val = schema_validator(ARTIFACTS / 'schemas/recovery-policy.schema.json', '#/$defs/recovery_policy_ref')
        pid = 'ak:policy:019ba000-0000-7000-8000-000000000003'
        self.assertTrue(ref_val.is_valid({'policy_id': pid, 'policy_revision': 1}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_version': 1}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_revision': '1'}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_revision': 0}))
        self.assertFalse(ref_val.is_valid({'policy_id': pid, 'policy_revision': True}))

        # Device reanchor payload rejects legacy recovery_policy_version and string revision.
        reanchor_val = schema_validator(ARTIFACTS / 'schemas/event-payload.schema.json', '#/$defs/device_reanchor_payload')
        base_reanchor = copy.deepcopy(self.receipt['recovery_unit']['events'][0]['event']['payload'])
        self.assertTrue(reanchor_val.is_valid(base_reanchor))
        legacy_reanchor = copy.deepcopy(base_reanchor)
        legacy_reanchor['recovery_policy_version'] = legacy_reanchor.pop('recovery_policy_revision')
        self.assertFalse(reanchor_val.is_valid(legacy_reanchor))
        wrong_type_reanchor = copy.deepcopy(base_reanchor)
        wrong_type_reanchor['recovery_policy_revision'] = '1'
        self.assertFalse(reanchor_val.is_valid(wrong_type_reanchor))

        # Opaque policy_tag for invite receive constraints and describe rate_limit_policy.
        invite_val = schema_validator(
            ARTIFACTS / 'schemas/invite-receive-policy.schema.json', '#/$defs/receive_policy_constraints'
        )
        rate_val = schema_validator(
            ARTIFACTS / 'schemas/service-describe.schema.json', '#/properties/rate_limit_policy'
        )
        for tag in ('01', '1', '2', '10', '2026-06-21', '2026-6-21'):
            self.assertTrue(invite_val.is_valid({'policy_tag': tag}))
            self.assertTrue(rate_val.is_valid({'policy_tag': tag, 'entries': []}))
        for bad_tag in (1, True, '', None):
            self.assertFalse(invite_val.is_valid({'policy_tag': bad_tag}))
            self.assertFalse(rate_val.is_valid({'policy_tag': bad_tag, 'entries': []}))
        self.assertFalse(invite_val.is_valid({'policy_version': '2026-06-21'}))

        # Exact string equality only: numeric/date equivalence does not hold.
        self.assertNotEqual('01', '1')
        self.assertNotEqual('2026-06-21', '2026-6-21')
        self.assertEqual('01', '01')


if __name__ == '__main__':
    unittest.main()
