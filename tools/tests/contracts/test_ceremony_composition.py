"""Cross-carrier invariants for the account, locator and socket ceremonies."""
import base64
import copy
import json
import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.artifact_lint.core import canonical_json, schema_validator
from tools.artifact_lint.fixtures import base58btc_encode
from tools.formal import ARTIFACTS, artifact


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class CeremonyComposition(unittest.TestCase):
    def test_explicit_space_wildcard_requires_realm_and_cannot_follow_ancestry(self):
        validator = schema_validator(ARTIFACTS/"schemas/resource-selector.schema.json", "#")
        scope = {"kind": "space", "realm_id": "ak:realm:" + "A"*44, "space_id": "*"}
        validator.validate(scope)
        for missing in ("realm_id", "space_id"):
            self.assertFalse(validator.is_valid({k: v for k, v in scope.items() if k != missing}))
        self.assertFalse(validator.is_valid(dict(scope, match_kind="children")))

    def test_forward_table_deduplicates_history_but_rechecks_each_use(self):
        from tools.generators.lib.content_backup_source import expand_forward_sources
        source = dict(service_resolution_index=0)
        first = dict(service_id="H", version="one")
        second = dict(service_id="H", version="two")
        body = dict(submission_kind="authority_forward", service_resolutions=[first],
                    content_backup_sources=[source, source], producer_device_evidence=source)
        calls = []

        def verify(entry):
            calls.append(entry["version"])
            return entry["service_id"], entry["version"]

        def authorize(row, field, entry):
            calls.append(field)
            return True

        def stable(request):
            expanded = expand_forward_sources(request, verify, authorize)
            del expanded["producer_device_evidence"]
            return canonical(expanded)

        expected = stable(body)
        self.assertEqual(calls, ["one", "origin_resolution", "origin_resolution", "service_resolution"])
        refreshed = dict(body, service_resolutions=[first, second],
                         producer_device_evidence=dict(service_resolution_index=1))
        self.assertEqual(stable(refreshed), expected)
        self.assertNotEqual(stable(dict(body, service_resolutions=[second])), expected)
        for bad in (dict(refreshed, service_resolutions=[first, dict(first)]),
                    dict(body, service_resolutions=[first, second]),
                    dict(body, service_resolutions=[]),
                    dict(refreshed, content_backup_sources=[dict(service_resolution_index=1)]),
                    dict(body, submission_kind="committed_replication"),
                    *(dict(body, producer_device_evidence=dict(service_resolution_index=i))
                      for i in (-1, True, 1, "0"))):
            with self.assertRaises(ValueError):
                stable(bad)
        with self.assertRaises(ValueError):
            expand_forward_sources(body, verify, lambda row, field, entry: field == "origin_resolution")

    def test_agent_genesis_requires_the_signed_initial_commitment(self):
        validator = schema_validator(ARTIFACTS/"schemas/event-payload.schema.json", "#/$defs/realm_create_payload")
        fixture = json.loads((ARTIFACTS/"fixtures/agent-authority-evidence-fixture.json").read_text(encoding="utf-8"))
        genesis = next(c for c in fixture["cases"] if c["case_id"] == "genesis_lifecycle_accept")["evidence"]["state"]["pcr_genesis_event"]["payload"]
        proof = genesis["birth_anchor_assertion"]
        self.assertTrue(validator.is_valid(genesis))
        self.assertFalse(validator.is_valid({"object": genesis["object"]}))
        for field in ("signature", "requested_scope_digest", "signature_algorithm"):
            incomplete = dict(proof)
            del incomplete[field]
            self.assertFalse(validator.is_valid(dict(genesis, birth_anchor_assertion=incomplete)))
        for extra in ({"requested_scope": {}}, {"requested_scope_digest": None}, {"requested_scope_digest": "00"}):
            self.assertFalse(validator.is_valid(dict(genesis, birth_anchor_assertion={**proof, **extra})))

    def test_account_handoff_dpop_canonical_intent(self):
        fixture = json.loads((ARTIFACTS / "fixtures/auth-session-proof-fixture.json").read_text(encoding="utf-8"))
        case = next(row["account_handoff"] for row in fixture["cases"] if row["name"] == "dpop_target_uri_binding")
        body = case["body"]
        validator = schema_validator(ARTIFACTS / "schemas/account-operations.schema.json",
                                     "#/$defs/account_handoff_request_body")
        validator.validate(body)
        self.assertFalse(validator.is_valid(dict(body, proof={})))
        for field in body:
            self.assertFalse(validator.is_valid({k: v for k, v in body.items() if k != field}))

        def digest(value):
            return "sha256:" + hashlib.sha256(canonical_json(value).encode()).hexdigest()

        self.assertEqual(digest(body), case["canonical_request_digest"])
        for field in body:
            self.assertNotEqual(digest(dict(body, **{field: body[field] + "a"})), digest(body))

        def b64(value):
            return base64.urlsafe_b64encode(value).rstrip(b"=")

        def submit(value, key, jti, claimed):
            jwk = dict(kty="OKP", crv="Ed25519", x=b64(key.public_key().public_bytes_raw()).decode())
            header = dict(typ="dpop+jwt", alg="EdDSA", jwk=jwk)
            claims = dict(htm="POST", htu=case["htu"], iat=case["iat"], jti=jti)
            if claimed is not None:
                claims["canonical_request_digest"] = claimed
            signing_input = b64(canonical(header)) + b"." + b64(canonical(claims))
            key.public_key().verify(key.sign(signing_input), signing_input)
            if claims.get("canonical_request_digest") != digest(value):
                return "signature_invalid"
            holder = b64(hashlib.sha256(canonical(jwk)).digest())
            with lock:
                if (holder, jti) in used:
                    return "unauthenticated"
                used.add((holder, jti))
                intent = (holder, digest(value))
                if value["request_id"] in accepted:
                    return "same_live_result" if accepted[value["request_id"]] == intent else "duplicate_conflict"
                accepted[value["request_id"]] = intent
                exchanges.append(value["authorization_code"])
                return "one_code_exchange"

        from concurrent.futures import ThreadPoolExecutor
        from threading import Lock

        lock, used, accepted, exchanges = Lock(), set(), {}, []
        holder = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        other = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        expected = case["scenarios"]
        changed = dict(body, authorization_code="substituted-code")
        self.assertEqual(submit(body, holder, "missing", None), expected["missing_digest"])
        self.assertEqual(submit(changed, holder, "changed", digest(body)), expected["changed_body_without_resigning"])
        self.assertFalse(exchanges)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda jti: submit(body, holder, jti, digest(body)), ("first", "second")))
        self.assertCountEqual(results, [expected["concurrent_fresh_jti"], "same_live_result"])
        reordered = dict(reversed(list(body.items())))
        self.assertEqual(submit(reordered, holder, "third", digest(body)), expected["same_second_fresh_jti_reordered_body"])
        self.assertEqual(submit(body, holder, "first", digest(body)), expected["reused_jti"])
        self.assertEqual(submit(changed, holder, "new", digest(changed)), expected["changed_body_resigned"])
        self.assertEqual(submit(body, other, "new", digest(body)), expected["changed_holder"])
        self.assertEqual(exchanges, [body["authorization_code"]])

    def test_direct_forward_digest_preserves_dictionary_and_all_four_events(self):
        from copy import deepcopy
        from tools.generators.lib.content_backup_source import direct_device_forward_digest, verify_direct_forward

        # Exercise the projection independently of schema and native-history tests.
        forward = "direct_conversation_founding_forward"
        devices = "producer_device_evidence"
        rows = [{"event": {"event_id": f"event-{n}", "actor_id": {"account_id": {"principal_id": "agent"}},
                           "producer_proof": {"verification_method": "owner#device"}}} for n in range(4)]
        attached = {"unit": {"events": rows}, "founding_authority_evidence": {"round": 3}}
        request = {"submission_kind": "authority_forward", forward: attached,
                   "endpoint_auth_bundles": [{"endpoint_bundle_id": "owner-bundle"}]}
        station_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        seen = []

        def check_original(event, proof):
            seen.append(event["event_id"])
            if "endpoint_liveness_attestation" not in proof:
                return proof["endpoint_bundle_id"] == "agent-bundle"
            signed = proof["endpoint_liveness_attestation"]
            unsigned = {k: v for k, v in signed.items() if k != "signature"}
            try:
                station_key.public_key().verify(
                    bytes.fromhex(signed["signature"]),
                    b"ak.endpoint_liveness_attestation.v1\n" + canonical(unsigned),
                )
            except InvalidSignature:
                return False
            return True

        def verify(body):
            verify_direct_forward(body, "G0", lambda row: (row["service_id"], row["version_id"]),
                                  lambda row, field, entry: entry["service_id"] == "H" and field == "service_resolution",
                                  check_original)

        body = deepcopy(request)
        body["service_resolutions"] = [{"service_id": "H", "version_id": 1}]
        expected = "sha256:" + hashlib.sha256(canonical(body)).hexdigest()
        liveness_unsigned = {
            "endpoint_bundle_id": "owner-bundle",
            "device_authorize_event_id": "auth-device-0",
            "attested_at": "2026-09-20T00:00:00.000Z",
            "expires_at": "2026-09-20T00:00:30.000Z",
            "verification_method": "did:web:h.example#assertion-1",
        }
        reusable_liveness = dict(
            liveness_unsigned,
            signature=station_key.sign(
                b"ak.endpoint_liveness_attestation.v1\n" + canonical(liveness_unsigned)
            ).hex(),
        )
        auth = {
            "event_ids": [f"event-{i}" for i in range(4)],
            "verification_method": "owner#device",
            "destination_service_id": "G0",
            "forward_body_digest": expected,
            "authorization_ref": {"event_id": "auth-device-0", "commit_id": "c-0", "stream_ref": "pcr", "stream_position": 0},
            "revision": {"commit_id": "c-0", "stream_position": 0},
            "governance_generation": "0",
            "accepted_at": "2026-08-01T00:00:00.000Z",
        }
        body[forward][devices] = {
            "endpoint_liveness_attestation": deepcopy(reusable_liveness),
            "service_resolution_index": 0,
            "founding_unit_device_authorization": auth,
        }
        self.assertEqual(direct_device_forward_digest(body), expected)
        seen.clear()
        verify(body)
        self.assertEqual(seen, [f"event-{n}" for n in range(4)])

        def swap(x):
            array = x[forward][devices]["founding_unit_device_authorization"]["event_ids"]
            array[1], array[2] = array[2], array[1]

        for mutate in (
            lambda x: x.pop("service_resolutions"),
            lambda x: x["service_resolutions"][0].update(version_id=99),
            lambda x: x[forward][devices].update(service_resolution_index=4),
            lambda x: x[forward][devices]["founding_unit_device_authorization"]["authorization_ref"].update(event_id="wrong-auth"),
            lambda x: x["service_resolutions"].append({"service_id": "H", "version_id": 2}),
            swap,
            lambda x: x[forward][devices]["founding_unit_device_authorization"]["event_ids"].pop(),
            lambda x: x["endpoint_auth_bundles"][0].update(endpoint_bundle_id="other"),
            lambda x: x[forward]["founding_authority_evidence"].update(round=4),
        ):
            changed = deepcopy(body)
            mutate(changed)
            with self.assertRaises(ValueError):
                verify(changed)

        request["endpoint_auth_bundles"][0]["endpoint_bundle_id"] = "agent-bundle"
        attached["producer_agent_evidence"] = {
            "endpoint_bundle_id": "agent-bundle",
            "authenticated_signer_evidence": {"verification_method": "owner#device", "subject_id": "agent"}}
        seen.clear()
        verify(request)
        self.assertEqual(seen, [f"event-{n}" for n in range(4)])
        with self.assertRaises(ValueError):
            verify(dict(request, service_resolutions=[{"service_id": "H", "version_id": 1}]))
        rows[2]["event"]["producer_proof"]["verification_method"] = "other"
        with self.assertRaises(ValueError):
            verify(request)

    def test_generation_counters_are_not_reference_handles(self):
        from tools.artifact_lint.object_target_naming import integer_reference_errors
        docs = {"number.schema.json": {"$defs": {"count": {"type": "integer"}}},
                "use.schema.json": {"properties": {
                    "target_ref": {"anyOf": [{"type": "null"}, {"$ref": "./number.schema.json#/$defs/count"}]},
                    "alias_refs": {"items": {"const": 1}},
                    "valid_ref": {"const": "1"}, "device_generation": {"type": "integer"}}}}
        self.assertEqual(len(list(integer_reference_errors(docs))), 2)

    def test_window_delivery_and_readable_predecessors_are_independent(self):
        validator = schema_validator(ARTIFACTS/"schemas/account-subscribe-frame.schema.json",
                                     "#/$defs/realm_stream_window")
        for delivered in (True, False):
            for earlier in (True, False):
                validator.validate(dict(stream_ref=dict(kind="realm", realm_id="ak:realm:" + "A"*44),
                                        head_commit_id="ak:stream_commit:" + "A"*44, next_position=12,
                                        limited=earlier, max_window_event_count=4, complete=delivered))

    def test_empty_terminal_page_cannot_claim_progress(self):
        for name, field, header in [
            ("member_roster", "members", {}),
            ("realm_list_page", "realms", {"snapshot_cursor": "ak:cursor:" + "A"*32, "snapshot_revision": 0}),
        ]:
            validator = schema_validator(ARTIFACTS/"schemas/account-subscribe-frame.schema.json",
                                         "#/$defs/" + name)
            end = {field: [], "has_more": False, **header}
            validator.validate(end)
            self.assertFalse(validator.is_valid(dict(end, has_more=True)))
            self.assertFalse(validator.is_valid(dict(end, next_cursor="ak:cursor:" + "A"*32)))
            self.assertFalse(validator.is_valid(dict(end, has_more=True, next_cursor="ak:cursor:" + "A"*32)))

    def test_preallocation_signature_survives_projection_without_server_ids(self):
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        domain = "ak.device_authorize_accepted_device_possession_proof.v1"
        registration = next(r for r in artifact("registry/proof-context-registry.json")["domain_separations"]
                            if r["domain"] == domain)
        did = "did:key:z" + base58btc_encode(b"\xed\x01" + signer.public_key().public_bytes_raw()).removeprefix("z")
        body = dict(account_id=dict(principal_id="ak:did_core:web:alice.example",
                                    station_id="ak:did_core:web:station.example"),
                    device_id="ak:device:01964137-0000-7000-8000-000000000001",
                    device_public_key_did=did, hpke_key="A"*43, algorithms=["Ed25519"],
                    gate_audience_uri="https://station.example/_arkret/gate/account",
                    client_nonce="A"*43, issued_at="2026-12-16T00:00:00.000Z")
        self.assertEqual(set(body), set(registration["binding_fields"]))
        prefix = (domain + "\n").encode()
        signature = signer.sign(prefix + canonical(body))
        proof = dict(body, device_signature=base64.urlsafe_b64encode(signature).decode().rstrip("="))
        validator = schema_validator(ARTIFACTS/"schemas/device-pairing.schema.json",
                                     "#/$defs/device_pairing_target_proof")
        validator.validate(proof)
        signer.public_key().verify(signature, prefix + canonical(body))
        for field in body:
            other = copy.deepcopy(body)
            if field == "account_id":
                other[field]["station_id"] = "ak:did_core:web:other.example"
            elif field == "algorithms":
                other[field].append("X25519")
            else:
                other[field] += "x"
            with self.assertRaises(InvalidSignature, msg=field):
                signer.public_key().verify(signature, prefix + canonical(other))
        self.assertFalse(validator.is_valid(dict(proof, server_nonce="A"*43)))

    def test_creation_preserves_claims_and_replay_does_not_replace_a_successor(self):
        operations = artifact("registry/operation-registry.json")["operations"]
        for suffix in ("device_pairing.command.create", "invite_locator.command.issue"):
            row = next(o for o in operations if o["operation_id"].endswith(suffix + ".v1"))
            self.assertEqual(row["idempotency_mechanism"], "idempotency_key")
            self.assertTrue(row["uncertain_outcome"]["requires_same_request_identity_and_canonical_intent"])
        states, replay = {}, {}

        def create(key, intent):
            if key in replay:
                saved, result = replay[key]
                if intent != saved:
                    raise ValueError("duplicate_conflict")
                return result
            for request, state in states.items():
                if state == "ready_for_claim":
                    states[request] = "expired"
            result = len(states) + 1
            states[result] = "ready_for_claim"
            replay[key] = intent, result
            return result

        first = create("a", "one")
        states[first] = "claimed"
        second = create("b", "two")
        third = create("c", "three")
        self.assertEqual(create("b", "two"), second)
        with self.assertRaises(ValueError):
            create("b", "changed")
        self.assertEqual(states, {first:"claimed", second:"expired", third:"ready_for_claim"})

    def test_signal_authority_cannot_be_dropped_or_borrowed_by_events(self):
        cases = artifact("fixtures/websocket-binding-fixture.json")["frame_schema_cases"]
        frames = {c["name"]: json.loads(c["wire_utf8"]) for c in cases}
        validator = schema_validator(ARTIFACTS/"schemas/websocket-frame.schema.json", "#/$defs/data")
        signal = frames["signal_data"]
        validator.validate(signal)
        authority = signal.pop("delivery_authority")
        self.assertFalse(validator.is_valid(signal))
        self.assertFalse(validator.is_valid(dict(frames["events_data"], delivery_authority=authority)))

    def test_rotation_create_retains_commitments_without_echoing_plan(self):
        path = ARTIFACTS / "schemas/security-transaction.schema.json"
        create = schema_validator(path, "#/$defs/security_transaction_create_response_body")
        resource = schema_validator(path, "#/$defs/security_rotation_transaction")
        token = "01964137-0000-7000-8000-000000000001"
        response = dict(
            transaction_id="ak:transaction:" + token, kind="security_rotation",
            account_id=dict(principal_id="ak:did_core:web:alice.example",
                            station_id="ak:did_core:web:station.example"),
            authorizing_device_id="ak:device:" + token, accepted_steps=[],
            created_at="2026-12-16T00:00:00.000Z", expires_at="2026-12-16T00:01:00.000Z",
            request_digest="sha256:" + "1"*64, prepared_plan_digest="sha256:" + "2"*64,
        )
        create.validate(response)
        self.assertFalse(resource.is_valid(response))
        self.assertFalse(create.is_valid(dict(response, prepared_plan={})))
        for field in ("request_digest", "prepared_plan_digest", "authorizing_device_id"):
            self.assertFalse(create.is_valid({k: v for k, v in response.items() if k != field}))

    def test_route_templates_have_no_overlapping_method_and_path(self):
        catalog = artifact("registry/contract-registry.json")["operation_registry"]
        seen = []
        for operation in catalog["operations"]:
            verb, path = operation["http"].split()
            parts = path.split("/")
            for other_verb, other_path, other_parts in seen:
                if verb != other_verb or len(parts) != len(other_parts):
                    continue
                overlaps = all(a == b or a.startswith("{") or b.startswith("{")
                               for a, b in zip(parts, other_parts))
                self.assertFalse(overlaps, (verb, path, other_path))
            seen.append((verb, path, parts))

    def test_event_transcript_projection_rejects_wrong_domain_and_mutations(self):
        # Shape fixtures supply only payloads. Use a fresh fixture signer and
        # compute a new content ID. This is not an admission or DID resolution test.
        cases = (
            ("mls-cross-station-welcome-replication", "mls_commit_item_with_welcomes_valid",
             ("event_submission", "event"), "ak.mls.commit"),
            ("published-did-registration", "complete_published_registration",
             ("published_identity", "pcr_genesis_unit", "events", 1), "ak.device.authorize"),
            ("security-transaction-resilience", "single_submit_recovery_receipt",
             ("recovery_unit", "events", 0, "event"), "ak.device.reanchor"),
        )
        registry = artifact("registry/proof-context-registry.json")
        row = next(r for r in registry["contexts"] if r["context"] == "ak.event_proof.v1")
        self.assertEqual(row["preimage_construction"], "jcs_binding_object")
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        key_id = "did:key:z" + base58btc_encode(
            b"\xed\x01" + signer.public_key().public_bytes_raw()).removeprefix("z")
        validator = schema_validator(ARTIFACTS / "schemas/event-envelope.schema.json", "#")
        for name, case, path, kind in cases:
            with self.subTest(kind=kind):
                vectors = artifact(f"fixtures/{name}-fixture.json")["schema_validation_cases"]
                source = next(r for r in vectors if r["name"] == case and r["expect_valid"])["instance"]
                for part in path:
                    source = source[part]
                self.assertEqual(source["kind"], kind)
                body = {k: v for k, v in source.items() if k not in ("unsigned", "event_id", "producer_proof")}
                digest = hashlib.sha256(canonical_json(body).encode()).digest()
                proof = {k: v for k, v in source["producer_proof"].items() if k in ("created_at", "domain", "audience")}
                proof["verification_method"] = key_id + "#" + key_id.split(":")[-1]
                binding = dict(context=row["context"], event_digest="sha256:" + digest.hex(),
                               actor_id=body["actor_id"], **proof)
                required = {field for field in row["binding_fields"] if not field.endswith("?")}
                self.assertLessEqual(required, set(binding))
                message = canonical_json(binding).encode()
                signature = signer.sign(message)
                proof["signature"] = base64.urlsafe_b64encode(signature).decode().rstrip("=")
                event_id = "ak:event:" + base64.urlsafe_b64encode(b"\x01" + digest).decode()
                validator.validate(dict(body, event_id=event_id, producer_proof=proof))
                signer.public_key().verify(signature, message)
                for changed in (dict(binding, context=kind), dict(binding, event_digest="sha256:" + "0"*64),
                                {k: v for k, v in binding.items() if k != "event_digest"}):
                    with self.assertRaises(InvalidSignature):
                        signer.public_key().verify(signature, canonical_json(changed).encode())
                with self.assertRaises(InvalidSignature):
                    signer.public_key().verify(bytes([signature[0] ^ 1]) + signature[1:], message)
