#!/usr/bin/env node
// Rebuild the key-backup AEAD and unlock-proof cryptographic KAT from §7.2.
import { readFileSync, writeFileSync } from 'node:fs';
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const path = resolve(root, 'spec/v1/artifacts/fixtures/key-backup-hardening-fixture.json');
const original = readFileSync(path, 'utf8');
const fixture = JSON.parse(original);
const vector = fixture.cases.find(c => c.name === 'unlock_proof');
const seed = Buffer.from([...Array(32).keys()]); // registered conformance_ed25519_fixture_key
const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey);
const publicBytes = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
const material = JSON.parse(readFileSync(resolve(root, 'spec/v1/artifacts/registry/test-material-registry.json'), 'utf8'));
const registered = material.published_signing_material.find(row => row.id === 'conformance_ed25519_fixture_key');
if (!registered || registered.fingerprint !== 'sha256:' + createHash('sha256').update(publicBytes).digest('hex')
    || !registered.source_fixtures.includes('spec/v1/artifacts/fixtures/key-backup-hardening-fixture.json')) {
  throw Error('offline Ed25519 key is not bound to the formal test-material registry');
}
const b64u = bytes => Buffer.from(bytes).toString('base64url');
const canonical = value => JSON.stringify(value, (_key, item) => item && !Array.isArray(item) && typeof item === 'object'
  ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : item);
function base58(bytes) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let s = '';
  while (n) { s = alphabet[Number(n % 58n)] + s; n /= 58n; }
  return '1'.repeat([...bytes].findIndex(b => b !== 0)) + s;
}
const multikey = 'z' + base58(Buffer.concat([Buffer.from([0xed, 0x01]), publicBytes]));
const did = 'did:key:' + multikey;
const old = vector.envelope;
// The fixed vector is a genesis envelope: plaintext metadata must agree with it.
vector.plaintext.series_sequence = 0;
const item = vector.plaintext.secret_entries[0];
const contents = [{ item_kind: item.item_kind, secret_key: item.secret_key }];
const encryption = { recipient_kind: 'secret_storage_key', recipient_key_ref: 'ak.secret_storage.v1', aead: { name: 'chacha20_poly1305', nonce: vector.crypto_transcript.nonce_b64u } };
const envelope = {
  backup_id: old.backup_id, actor_id: old.actor_id,
  backup_version: 'kb_hardening_kat', series_id: old.series_id, series_sequence: 0,
  created_at: old.created_at, encryption,
  contents, ciphertext: '',
  signature_proof: {
    device_id: vector.session.requesting_device_id,
    verification_method: did + '#' + multikey,
    signature_algorithm: 'Ed25519', signature: '',
    device_authorize_event_id: 'ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD'
  }
};
const aad = canonical({
  schema: 'ak.schema.key_backup.v1', actor_id: envelope.actor_id, device_id: null,
  backup_kind: 'secret_storage', backup_version: envelope.backup_version,
  created_at: envelope.created_at, item_kinds: [...new Set(contents.map(c => c.item_kind))].sort(),
  recipient_kind: encryption.recipient_kind, recipient_key_ref: encryption.recipient_key_ref
});
const plaintext = canonical(vector.plaintext);
const key = Buffer.from(vector.crypto_transcript.key_b64u, 'base64url');
const nonce = Buffer.from(encryption.aead.nonce, 'base64url');
const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
cipher.setAAD(Buffer.from(aad));
const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const tag = cipher.getAuthTag();
const combined = Buffer.concat([encrypted, tag]);
const digest = 'sha256:' + createHash('sha256').update(combined).digest('hex');
envelope.ciphertext = b64u(combined);
if (vector.plaintext.backup_kind !== 'secret_storage') throw Error('wrong backup kind');
for (const field of ['backup_id', 'series_id', 'series_sequence']) {
  if (envelope[field] !== vector.plaintext[field]) throw Error(`plaintext/envelope ${field} mismatch`);
}
if (canonical(contents) !== canonical(vector.plaintext.secret_entries.map(({ item_kind, secret_key }) => ({ item_kind, secret_key })))) {
  throw Error('plaintext/public contents mismatch');
}
const envelopeUnsigned = structuredClone(envelope);
delete envelopeUnsigned.signature_proof.signature;
envelope.signature_proof.signature = b64u(sign(null, Buffer.from('ak.key_backup_signature.v1\n' + canonical(envelopeUnsigned)), privateKey));
vector.envelope = envelope;
vector.session.requesting_device_public_key_did = did;
vector.proof.ciphertext_digest = digest;
vector.proof.signature_proof.verification_method = did + '#' + multikey;
const proofUnsigned = structuredClone(vector.proof);
delete proofUnsigned.signature_proof.signature;
vector.proof.signature_proof.signature = b64u(sign(null, Buffer.from('ak.key_backup_unlock_proof_signature.v1\n' + canonical(proofUnsigned)), privateKey));
vector.test_key = {
  algorithm: 'Ed25519', private_key_seed: b64u(seed), public_key: b64u(publicBytes),
  note: 'Public offline conformance key registered in test-material-registry.json; live authorization MUST reject it as test_signing_material_denied.'
};
vector.crypto_transcript = {
  aead: 'chacha20_poly1305',
  key_b64u: b64u(key), nonce_b64u: b64u(nonce), aad_canonical_json: aad,
  plaintext_canonical_json: plaintext, ciphertext_b64u: b64u(encrypted), tag_b64u: b64u(tag),
  ciphertext_and_tag_b64u: b64u(combined), ciphertext_digest: digest, tag_length_bytes: 16,
  envelope_signing_jcs: canonical(envelopeUnsigned), proof_signing_jcs: canonical(proofUnsigned)
};
vector.expected.valid_unlock = 'test_signing_material_denied';
vector.expected.cryptographic_envelope_signature = 'valid';
vector.expected.cryptographic_proof_signature = 'valid';
vector.expected.cryptographic_aead_open = 'valid';
vector.assertions = vector.assertions.map(a => a.includes('the real Ed25519 signature')
  ? 'The published Ed25519 key proves offline transcript validity; live authorization rejects this key as test_signing_material_denied.' : a);

// Independent cryptographic checks, including negative mutation controls.
const open = (aadBytes, encryptedBytes) => {
  const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aadBytes));
  decipher.setAuthTag(encryptedBytes.subarray(-16));
  return Buffer.concat([decipher.update(encryptedBytes.subarray(0, -16)), decipher.final()]).toString();
};
if (open(aad, combined) !== plaintext) throw Error('AEAD positive control failed');
for (const [changedAad, changedBytes] of [[aad + ' ', combined], [aad, Buffer.concat([Buffer.from([combined[0] ^ 1]), combined.subarray(1)])]]) {
  try { open(changedAad, changedBytes); throw Error('AEAD mutation accepted'); } catch (e) { if (e.message === 'AEAD mutation accepted') throw e; }
}
for (const [payload, signature] of [['ak.key_backup_signature.v1\n' + canonical(envelopeUnsigned), envelope.signature_proof.signature], ['ak.key_backup_unlock_proof_signature.v1\n' + canonical(proofUnsigned), vector.proof.signature_proof.signature]]) {
  if (!verify(null, Buffer.from(payload), publicKey, Buffer.from(signature, 'base64url'))) throw Error('Ed25519 positive control failed');
  if (verify(null, Buffer.from(payload + ' '), publicKey, Buffer.from(signature, 'base64url'))) throw Error('Ed25519 mutation accepted');
}

// Rebuild and verify the 4-branch online delete_authority KAT from §7.8 / §7.8.1.
const deleteVector = fixture.cases.find(c => c.name === 'delete_authority');
if (!deleteVector) throw Error('missing delete_authority case in key-backup-hardening-fixture.json');

function deriveRoleSigner(role) {
  const roleSeed = createHash('sha256').update(Buffer.concat([seed, Buffer.from(':key_backup_delete_kat:' + role, 'utf8')])).digest();
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), roleSeed]), format: 'der', type: 'pkcs8' });
  const pub = createPublicKey(priv);
  const pubBytes = pub.export({ format: 'der', type: 'spki' }).subarray(-32);
  const mk = 'z' + base58(Buffer.concat([Buffer.from([0xed, 0x01]), pubBytes]));
  return {
    role,
    privateKey: priv,
    publicKey: pub,
    publicKeyB64u: b64u(pubBytes),
    verificationMethod: `did:key:${mk}#${mk}`
  };
}

const roleSigners = {
  recovery_unlock: deriveRoleSigner('recovery_unlock'),
  device_1: deriveRoleSigner('device_1'),
  device_2: deriveRoleSigner('device_2'),
  device_3_non_member: deriveRoleSigner('device_3_non_member'),
  did_root: deriveRoleSigner('did_root'),
  recovery_service: deriveRoleSigner('recovery_service')
};

const accountId = {
  principal_id: 'ak:did_core:webvh:z6mkfixture',
  station_id: 'ak:did_core:webvh:z6mkfixtureStation'
};
const backupA = 'ak:backup:0196419b-0000-7000-8000-000000000201';
const backupB = 'ak:backup:0196419b-0000-7000-8000-000000000202';
const backupC = 'ak:backup:0196419b-0000-7000-8000-000000000203';
const device1Id = 'ak:device:0196419b-0000-7000-8000-000000000001';
const device2Id = 'ak:device:0196419b-0000-7000-8000-000000000002';
const device3Id = 'ak:device:0196419b-0000-7000-8000-000000000003';
const recoveryServiceId = 'ak:did_core:web:recovery-service.example';

const challengeRecord = {
  challenge_token: 'delchal_0196419b000070008000000000000400',
  challenge: b64u(Buffer.alloc(32, 0x05)),
  operation: 'ak.self.keys.backup.command.erase.v1',
  account_id: accountId,
  backup_id: backupB,
  tail_backup_id: backupB,
  policy_authority_commit_ref: 'ak:stream_commit:AaqYRIvfU1dlhNUwPI738fd8hrfVhnXOuhoGWViFf258',
  root_authority_commit_ref: 'ak:stream_commit:AcQajqaKFvyDoMpqpSlBvMh0d4gheZsVPhbHaTlqXtkV',
  active_series_id: 'ak:backup_series:0196419b-0000-7000-8000-000000000300',
  series_pointer_revision: '1',
  series_tail_mutation_revision: '2',
  audience: 'https://station.example',
  service_id: 'ak:did_core:webvh:z6mkfixtureStation',
  request_id: 'ak:request:0196419b-0000-7000-8000-000000000500',
  issued_at: '2026-06-19T00:00:00.000Z',
  expires_at: '2026-06-19T00:05:00.000Z'
};

const deleteReason = 'superseded_tail_cleanup';
const proofCreatedAt = '2026-06-19T00:01:00.000Z';

function buildDeleteTranscript(authorityBranch, overrides = {}) {
  const tx = {
    context: overrides.context ?? 'ak.key_backup_delete_proof.v1',
    operation: challengeRecord.operation,
    authority_branch: authorityBranch
  };
  if (authorityBranch === 'device_quorum') {
    tx.min_device_count = overrides.min_device_count ?? 2;
  }
  if (authorityBranch === 'trusted_recovery_service') {
    tx.recovery_service_id = overrides.recovery_service_id ?? recoveryServiceId;
  }
  Object.assign(tx, {
    request_id: challengeRecord.request_id,
    account_id: challengeRecord.account_id,
    backup_id: challengeRecord.backup_id,
    tail_backup_id: challengeRecord.tail_backup_id,
    policy_authority_commit_ref: challengeRecord.policy_authority_commit_ref,
    root_authority_commit_ref: challengeRecord.root_authority_commit_ref,
    active_series_id: challengeRecord.active_series_id,
    series_pointer_revision: challengeRecord.series_pointer_revision,
    series_tail_mutation_revision: challengeRecord.series_tail_mutation_revision,
    reason: overrides.reason !== undefined ? overrides.reason : deleteReason,
    challenge_token: challengeRecord.challenge_token,
    challenge: challengeRecord.challenge,
    audience: challengeRecord.audience,
    service_id: challengeRecord.service_id,
    issued_at: challengeRecord.issued_at,
    expires_at: challengeRecord.expires_at
  });
  return tx;
}

function signDetachedDeleteProof(transcriptObj, signer) {
  const transcriptJcs = canonical(transcriptObj);
  const payloadDigest = 'sha256:' + createHash('sha256').update(transcriptJcs).digest('hex');
  const bindingObject = {
    ...transcriptObj,
    payload_digest: payloadDigest,
    verification_method: signer.verificationMethod,
    created_at: proofCreatedAt
  };
  const bindingJcs = canonical(bindingObject);
  const sigB64u = b64u(sign(null, Buffer.from(bindingJcs), signer.privateKey));
  return {
    transcriptJcs,
    payloadDigest,
    bindingObject,
    bindingJcs,
    detachedProof: {
      verification_method: signer.verificationMethod,
      payload_digest: payloadDigest,
      created_at: proofCreatedAt,
      signature: sigB64u
    }
  };
}

const ruTx = buildDeleteTranscript('recovery_unlock');
const ruSigned = signDetachedDeleteProof(ruTx, roleSigners.recovery_unlock);

const dqTx = buildDeleteTranscript('device_quorum');
const dqSigned1 = signDetachedDeleteProof(dqTx, roleSigners.device_1);
const dqSigned2 = signDetachedDeleteProof(dqTx, roleSigners.device_2);
const dqSignedNonMember = signDetachedDeleteProof(dqTx, roleSigners.device_3_non_member);

const drTx = buildDeleteTranscript('did_root');
const drSigned = signDetachedDeleteProof(drTx, roleSigners.did_root);

const trsTx = buildDeleteTranscript('trusted_recovery_service');
const trsDeviceSigned = signDetachedDeleteProof(trsTx, roleSigners.device_1);
const trsServiceSigned = signDetachedDeleteProof(trsTx, roleSigners.recovery_service);

const wrongContextTx = buildDeleteTranscript('recovery_unlock', { context: 'ak.account_status_record_proof.v1' });
const wrongContextSigned = signDetachedDeleteProof(wrongContextTx, roleSigners.recovery_unlock);

// Verify all positive and negative Ed25519 signatures before writing fixture.
for (const [signedItem, signer] of [
  [ruSigned, roleSigners.recovery_unlock],
  [dqSigned1, roleSigners.device_1],
  [dqSigned2, roleSigners.device_2],
  [dqSignedNonMember, roleSigners.device_3_non_member],
  [drSigned, roleSigners.did_root],
  [trsDeviceSigned, roleSigners.device_1],
  [trsServiceSigned, roleSigners.recovery_service],
  [wrongContextSigned, roleSigners.recovery_unlock]
]) {
  if (!verify(null, Buffer.from(signedItem.bindingJcs), signer.publicKey, Buffer.from(signedItem.detachedProof.signature, 'base64url'))) {
    throw Error('delete_authority Ed25519 positive control failed');
  }
  if (verify(null, Buffer.from(signedItem.bindingJcs + ' '), signer.publicKey, Buffer.from(signedItem.detachedProof.signature, 'base64url'))) {
    throw Error('delete_authority Ed25519 mutation accepted');
  }
}
if (wrongContextSigned.payloadDigest === ruSigned.payloadDigest) {
  throw Error('cross-context transcript digest collision');
}

Object.assign(deleteVector, {
  name: 'delete_authority',
  vector: 'ak.vector.key_backup.delete_authority.v1',
  kind: 'active_series_tail_delete_authority',
  proof_context: 'ak.key_backup_delete_proof.v1',
  consumer_operation: 'ak.self.keys.backup.command.erase.v1',
  initiating_caller: {
    authenticated_device_id: device1Id,
    device_generation: 1,
    online_session_required: true,
    recovery_session_dependency: 'none'
  },
  role_public_keys: Object.fromEntries(
    Object.entries(roleSigners).map(([k, v]) => [k, {
      derivation: `SHA-256(conformance_ed25519_fixture_key_seed || ":key_backup_delete_kat:${v.role}")`,
      public_key_b64u: v.publicKeyB64u,
      verification_method: v.verificationMethod
    }])
  ),
  frozen_authority_context: {
    active_recovery_policy: {
      policy_authority_commit_ref: challengeRecord.policy_authority_commit_ref,
      methods: ['recovery_unlock', 'device_quorum', 'did_root', 'trusted_recovery_service'],
      recovery_unlock_verification_methods: [roleSigners.recovery_unlock.verificationMethod],
      device_quorum: {
        min_device_count: 2,
        member_ids: [device1Id, device2Id]
      },
      did_root_enabled: true,
      trusted_recovery_services: [
        {
          recovery_service_id: recoveryServiceId,
          authorization_verification_method: roleSigners.recovery_service.verificationMethod
        }
      ]
    },
    active_account_devices: [
      { device_id: device1Id, verification_method: roleSigners.device_1.verificationMethod, in_quorum_member_ids: true },
      { device_id: device2Id, verification_method: roleSigners.device_2.verificationMethod, in_quorum_member_ids: true },
      { device_id: device3Id, verification_method: roleSigners.device_3_non_member.verificationMethod, in_quorum_member_ids: false }
    ],
    did_root_control_authority: {
      root_authority_commit_ref: challengeRecord.root_authority_commit_ref,
      verification_method: roleSigners.did_root.verificationMethod
    }
  },
  challenge_record: challengeRecord,
  positive_branches: [
    {
      branch: 'recovery_unlock',
      transcript: ruTx,
      transcript_jcs: ruSigned.transcriptJcs,
      payload_digest: ruSigned.payloadDigest,
      binding_jcs: ruSigned.bindingJcs,
      request_body: {
        request_id: challengeRecord.request_id,
        challenge_token: challengeRecord.challenge_token,
        reason: deleteReason,
        proof: {
          kind: 'recovery_unlock',
          proof: ruSigned.detachedProof
        }
      },
      expected_status: 204
    },
    {
      branch: 'device_quorum',
      transcript: dqTx,
      transcript_jcs: dqSigned1.transcriptJcs,
      payload_digest: dqSigned1.payloadDigest,
      member_binding_jcs: [dqSigned1.bindingJcs, dqSigned2.bindingJcs],
      request_body: {
        request_id: challengeRecord.request_id,
        challenge_token: challengeRecord.challenge_token,
        reason: deleteReason,
        proof: {
          kind: 'device_quorum',
          min_device_count: 2,
          signatures: [
            { device_id: device1Id, proof: dqSigned1.detachedProof },
            { device_id: device2Id, proof: dqSigned2.detachedProof }
          ]
        }
      },
      expected_status: 204
    },
    {
      branch: 'did_root',
      transcript: drTx,
      transcript_jcs: drSigned.transcriptJcs,
      payload_digest: drSigned.payloadDigest,
      binding_jcs: drSigned.bindingJcs,
      request_body: {
        request_id: challengeRecord.request_id,
        challenge_token: challengeRecord.challenge_token,
        reason: deleteReason,
        proof: {
          kind: 'did_root',
          proof: drSigned.detachedProof
        }
      },
      expected_status: 204,
      expected_side_effects: {
        reanchor_triggered: false,
        device_generation_before: 1,
        device_generation_after: 1,
        account_erasure_triggered: false
      }
    },
    {
      branch: 'trusted_recovery_service',
      transcript: trsTx,
      transcript_jcs: trsDeviceSigned.transcriptJcs,
      payload_digest: trsDeviceSigned.payloadDigest,
      initiating_device_binding_jcs: trsDeviceSigned.bindingJcs,
      recovery_service_binding_jcs: trsServiceSigned.bindingJcs,
      request_body: {
        request_id: challengeRecord.request_id,
        challenge_token: challengeRecord.challenge_token,
        reason: deleteReason,
        proof: {
          kind: 'trusted_recovery_service',
          recovery_service_id: recoveryServiceId,
          initiating_device_proof: trsDeviceSigned.detachedProof,
          recovery_service_proof: trsServiceSigned.detachedProof
        }
      },
      expected_status: 204
    }
  ],
  negative_cases: [
    {
      name: 'device_quorum_non_policy_member_rejected',
      proof: {
        kind: 'device_quorum',
        min_device_count: 2,
        signatures: [
          { device_id: device1Id, proof: dqSigned1.detachedProof },
          { device_id: device3Id, proof: dqSignedNonMember.detachedProof }
        ]
      },
      cryptographic_signatures_valid: true,
      expected_error: 'failed_precondition'
    },
    {
      name: 'device_quorum_duplicate_member_below_threshold_rejected',
      proof: {
        kind: 'device_quorum',
        min_device_count: 2,
        signatures: [
          { device_id: device1Id, proof: dqSigned1.detachedProof },
          { device_id: device1Id, proof: dqSigned1.detachedProof }
        ]
      },
      expected_error: 'failed_precondition'
    },
    {
      name: 'trusted_recovery_service_single_signature_rejected',
      proof: {
        kind: 'trusted_recovery_service',
        recovery_service_id: recoveryServiceId,
        recovery_service_proof: trsServiceSigned.detachedProof
      },
      expected_error: 'schema_violation'
    },
    {
      name: 'legacy_recovery_session_id_field_rejected',
      proof: {
        kind: 'recovery_unlock',
        recovery_session_id: 'ak:recovery_session:0196419b-0000-7000-8000-000000000100',
        proof: ruSigned.detachedProof
      },
      expected_error: 'schema_violation'
    },
    {
      name: 'revoked_empty_policy_methods_did_root_rejected',
      policy_methods_override: [],
      proof: {
        kind: 'did_root',
        proof: drSigned.detachedProof
      },
      expected_error: 'failed_precondition'
    },
    {
      name: 'wrong_consumer_context_transcript_rejected',
      proof: {
        kind: 'recovery_unlock',
        proof: wrongContextSigned.detachedProof
      },
      expected_error: 'signature_invalid'
    }
  ],
  dual_revision_and_idempotency_trace: {
    active_series_id: challengeRecord.active_series_id,
    steps: [
      {
        step: 'append_A_then_B',
        series_pointer_revision: '1',
        series_tail_mutation_revision_before_B: '1',
        series_tail_mutation_revision_after_B: '2',
        tail_backup_id_after_B: backupB,
        signed_active_series_record_rewritten: false
      },
      {
        step: 'erase_tail_B_first_execution',
        request_id: challengeRecord.request_id,
        target_backup_id: backupB,
        series_pointer_revision: '1',
        series_tail_mutation_revision_before: '2',
        series_tail_mutation_revision_after: '3',
        tail_backup_id_after: backupA,
        expected_status: 204
      },
      {
        step: 'append_C_then_exact_retry_lost_erase_B',
        appended_backup_id: backupC,
        series_pointer_revision: '1',
        series_tail_mutation_revision_after_C: '4',
        tail_backup_id_after_C: backupC,
        retry_request_id: challengeRecord.request_id,
        retry_target_backup_id: backupB,
        idempotency_checked_before_dual_revision: true,
        expected_retry_status: 204,
        c_preserved: true,
        series_tail_mutation_revision_after_retry: '4',
        mutated_digest_same_request_id_error: 'duplicate_conflict'
      }
    ]
  },
  assertions: [
    'online recovery_unlock, device_quorum over active policy member_ids at policy min_device_count, opt-in did_root anchored by root_authority_commit_ref, and dual-signed online trusted_recovery_service (initiating_device_proof + recovery_service_proof) are the exact four closed authority branches with zero recovery_session_id dependency',
    'every branch signs one canonical 21-slot delete-intent transcript under context ak.key_backup_delete_proof.v1 binding policy_authority_commit_ref, root_authority_commit_ref, active_series_id, series_pointer_revision, series_tail_mutation_revision, and tail_backup_id',
    'a transcript carrying another consumer context yields a different digest and fails closed, and any legacy recovery_session_id or single-signature trusted_recovery_service carrier fails schema validation',
    'active non-member device signatures in device_quorum, duplicate device_ids below min_device_count, ordinary single-device proofs, non-tail deletion, and explicitly revoked methods: [] policies fail closed',
    'same-series append and tail erase advance only series_tail_mutation_revision while keeping series_pointer_revision and the signed active-series record untouched, and did_root tail erase triggers zero device reanchor, generation increment, or account erasure',
    'idempotency on (account_id, backup_id, request_id) runs before dual-revision verification so an exact lost-response retry after appending a newer tail C replays 204 without deleting C or advancing series_tail_mutation_revision'
  ]
});
const generated = JSON.stringify(fixture, null, 2) + '\n';
if (process.argv.includes('--check')) {
  if (original !== generated) { console.error('key-backup hardening KAT drift; regenerate with node tools/regenerate_key_backup_hardening_kat.mjs'); process.exit(1); }
  console.log('key-backup hardening KAT: exact §7.2 AEAD, signatures, and negative mutations OK');
} else {
  writeFileSync(path, generated);
  console.log('regenerated key-backup hardening KAT');
}
