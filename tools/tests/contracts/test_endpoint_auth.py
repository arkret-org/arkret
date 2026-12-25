"""UAA protocol model. Synthetic identity inputs, real Ed25519 transcripts."""
from copy import deepcopy
from datetime import datetime, timedelta
from hashlib import sha256
from base64 import urlsafe_b64decode, urlsafe_b64encode
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_contact_round_kat import decode_did_key_ed25519_raw32
from tools.generators.lib.transcript import canonical
from tools.tests.contracts.test_transcript_descriptors import document, ART


def digest(item):
    return "sha256:" + sha256(canonical(item)).hexdigest()


def message(domain, obj):
    if domain == "capability_candidate_pop":
        obj = {k: obj[k] for k in ("account_id", "device_generation", "endpoint_subject", "candidate_issued_at")}
    return ("ak.endpoint_auth." + domain + ".v1\n").encode() + canonical(obj)


def public(encoded):
    return Ed25519PublicKey.from_public_bytes(urlsafe_b64decode(encoded + "="))


def check(condition):
    if not condition:
        raise ValueError("endpoint authorization rejected")


def verify_path(anchor, path, when, revoked=()):
    check(len(path) <= 2)
    issuer, key = anchor["anchor_device_id"], anchor["anchor_signing_key"]
    window = None
    for depth, cert in enumerate(path, 1):
        body = dict(cert)
        issuer_sig = body.pop("issuer_signature")
        public(key).verify(urlsafe_b64decode(issuer_sig + "=="), message("endpoint_capability_cert", body))
        pop = body.pop("candidate_pop_signature")
        target = body["endpoint_subject"]
        key = target["signing_key"]
        public(key).verify(urlsafe_b64decode(pop + "=="), message("capability_candidate_pop", body))
        check(body["delegation_depth"] == depth and issuer == body["issuer_device_id"])
        check(issuer not in revoked and target.get("device_id") not in revoked)
        check(all(body[k] == anchor[k] for k in ("account_id", "device_generation")))
        start, end = (datetime.fromisoformat(body[k]) for k in ("not_before", "expires_at"))
        check(start <= when < end)
        check(end - start <= timedelta(days=1 if target["kind"] == "ephemeral_session" else 90))
        check(window is None or window[0] <= start < end <= window[1])
        window = start, end
        if depth < len(path):
            check(target["kind"] == "human_device")
            issuer = target["device_id"]
    return key


def check_policy(old, new, method, votes, known_revision, known_digest):
    check(old["policy_revision"] >= known_revision)
    if old["policy_revision"] == known_revision:
        check(digest(old) == known_digest)
    check(new["previous_policy_digest"] == digest(old))
    check(new["policy"]["policy_revision"] > old["policy_revision"])
    allowed = {entry["kind"]: entry for entry in old["methods"]}
    check(method in allowed)
    if method == "device_quorum":
        rule = allowed[method]
        check(set(votes) <= set(rule["member_ids"]))
        check(len(set(votes)) == len(votes) >= rule["min_device_count"])


def check_leaf(entry, expected, actual, key, bound_id, verified_id, prior_generation, generation):
    check(entry in {"genesis", "add", "update", "commit", "external"})
    check(expected == actual and actual[1] != "ephemeral_session")
    check(actual[3] == key and bound_id == verified_id)
    if entry == "external":
        check(generation > prior_generation)


def check_commit(previous_time, committed_at, position, fence, trusted_key, fact_key):
    check(committed_at >= previous_time and trusted_key == fact_key)
    check(fence is None or position < fence)


class EndpointAuthTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = document("fixtures/crypto-signature-fixture.json")["transcript_kats"]
        cls.cases = {k.split(".")[2]: v for k, v in cases.items() if k.startswith("ak.endpoint_auth.")}
        cls.anchor = cls.cases["account_generation_cert"]["carrier"]
        cls.cap = cls.cases["endpoint_capability_cert"]["carrier"]
        cls.now = datetime.fromisoformat(cls.cap["not_before"])
        cls.subject = cls.cap["endpoint_subject"]

    def test_republication_approval_has_independent_closed_transcript(self):
        kat = self.cases["recovery_policy_republication_device_approval"]
        carrier = deepcopy(kat["carrier"])
        witness = carrier["republication_device_approval"]
        self.assertEqual(set(witness), {"approver_device_id", "capability_path", "signature"})
        self.assertEqual(urlsafe_b64decode(witness.pop("signature") + "==").hex(), kat["signature_hex"])
        carrier["authority_proof"].pop("signatures")
        transcript = message("recovery_policy_republication_device_approval", carrier)
        self.assertEqual(sha256(transcript).hexdigest(), kat["input_sha256"])
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(kat["public_key_hex"]))
        signature = bytes.fromhex(kat["signature_hex"])
        key.verify(signature, transcript)
        with self.assertRaises(InvalidSignature):
            key.verify(signature, message("recovery_policy_cert", carrier))

    def test_recovery_service_selector_and_historical_rotation(self):
        # Synthetic native-method history with independently pinned service roots.
        old, current, host = [Ed25519PrivateKey.from_private_bytes(bytes([k])*32) for k in (1, 2, 3)]
        kid = "did:webvh:Scid:recovery.example#authorize"
        sid = "ak:did_core:webvh:Scid"
        audience = "recovery:account"
        policy = [(sid, audience, kid)]
        history = [(1, 8, old.public_key()), (8, 30, current.public_key())]
        proof = dict(method="trusted_recovery_service", signer_kids=[kid],
                     recovery_service_audience=audience, device_witnesses=[])
        cert = dict(issued_at=7, authority_proof=proof)
        transcript = message("account_generation_cert", cert)
        sig = old.sign(transcript)

        def verify(entries, candidate, signature, resolutions):
            signer, = candidate["authority_proof"]["signer_kids"]
            projected = "ak:did_core:webvh:" + signer.split(":")[2]
            check(len(set(row[2] for row in entries)) == len(entries))
            check((projected, candidate["authority_proof"]["recovery_service_audience"], signer) in entries)
            check(list(resolutions) == [projected])
            cut = candidate["issued_at"]
            key, = [key for start, end, key in resolutions[projected] if start <= cut < end]
            key.verify(signature, message("account_generation_cert", candidate))

        verify(policy, cert, sig, {sid: history})
        for bad in [policy + [(sid, "other", kid)], [("ak:did_core:webvh:Other", audience, kid)],
                    [(sid, "other", kid)]]:
            with self.assertRaises(ValueError):
                verify(bad, cert, sig, {sid: history})
        for bad in [{}, {sid: history[1:]}, {sid: history, "unused": history}]:
            with self.assertRaises(ValueError):
                verify(policy, cert, sig, bad)
        for forged in [current.sign(transcript), host.sign(transcript)]:
            with self.assertRaises(InvalidSignature):
                verify(policy, cert, forged, {sid: history})
        altered = dict(cert, authority_proof=dict(proof, recovery_service_audience="other"))
        with self.assertRaises(InvalidSignature):
            verify([(sid, "other", kid)], altered, sig, {sid: history})

    def test_full_signature_binding(self):
        for domain, case in self.cases.items():
            cert = deepcopy(case["carrier"])
            if domain == "generation_anchor_pop":
                del cert["authority_proof"]
                signature = cert.pop("anchor_device_pop_signature")
            elif domain == "capability_candidate_pop":
                del cert["issuer_signature"]
                signature = cert.pop("candidate_pop_signature")
            elif domain == "reconfirmation_holder":
                signature = cert.pop("holder_signature")
            elif domain == "endpoint_capability_cert":
                signature = cert.pop("issuer_signature")
            elif domain == "recovery_policy_republication_device_approval":
                signature = cert["republication_device_approval"].pop("signature")
                cert["authority_proof"].pop("signatures")
            else:
                signature, = cert["authority_proof"].pop("signatures")
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(case["public_key_hex"]))
            raw = urlsafe_b64decode(signature + "==")
            key.verify(raw, message(domain, cert))
            with self.assertRaises(InvalidSignature):
                key.verify(raw, message(domain, dict(cert, device_generation=9)))

    def test_frozen_candidate_and_exchange_boundaries(self):
        candidate = {
            k: self.cap[k]
            for k in ("account_id", "device_generation", "endpoint_subject", "candidate_issued_at")
        }
        schemas = [document(path) for path in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in schemas)
        base = "https://arkret.org/v1/schemas/endpoint-auth-bundle.schema.json#/$defs/"
        self.assertNotIn(
            "endpoint_capability_proposal",
            document("schemas/endpoint-auth-bundle.schema.json")["$defs"],
        )
        validator = Draft202012Validator({"$ref": base + "endpoint_capability_candidate_pop_input"}, registry=registry)
        validator.validate(candidate)
        self.assertEqual(len(candidate), 4)
        self.assertFalse(validator.is_valid(self.cap))
        legacy_proposal = {k: v for k, v in self.cap.items() if k not in ("issuer_signature", "candidate_pop_signature")}
        self.assertFalse(validator.is_valid(legacy_proposal))
        for k in candidate:
            self.assertFalse(validator.is_valid({f: v for f, v in candidate.items() if f != k}))
        public_key = public(self.subject["signing_key"])
        signature = urlsafe_b64decode(self.cap["candidate_pop_signature"] + "==")

        def accept(item, received, accepted, parent_expires=None, flow_expires=None):
            start = datetime.fromisoformat(item["not_before"])
            issued = datetime.fromisoformat(item["candidate_issued_at"])
            check(issued <= received + timedelta(seconds=60))
            ceilings = [issued + timedelta(seconds=900), datetime.fromisoformat(item["expires_at"])]
            if parent_expires is not None:
                ceilings.append(parent_expires)
            if flow_expires is not None:
                ceilings.append(flow_expires)
            check(start <= accepted < min(ceilings))
            public_key.verify(signature, message("capability_candidate_pop", item))

        accept(self.cap, self.now - timedelta(seconds=60), self.now + timedelta(milliseconds=899999))
        accept(
            self.cap,
            self.now,
            self.now + timedelta(seconds=10),
            parent_expires=self.now + timedelta(seconds=20),
            flow_expires=self.now + timedelta(seconds=15),
        )
        for received, accepted in ((-61, 1), (0, 900), (0, 901), (-10, -1)):
            with self.assertRaises(ValueError):
                accept(self.cap, self.now + timedelta(seconds=received), self.now + timedelta(seconds=accepted))
        with self.assertRaises(ValueError):
            accept(self.cap, self.now, self.now + timedelta(seconds=20), parent_expires=self.now + timedelta(seconds=20))
        with self.assertRaises(ValueError):
            accept(self.cap, self.now, self.now + timedelta(seconds=15), flow_expires=self.now + timedelta(seconds=15))
        # Only the issuer chooses the delegation path and certificate window.
        accept(dict(self.cap, issuer_device_id="other", delegation_depth=2), self.now, self.now)
        for field in ("account_id", "device_generation", "endpoint_subject"):
            with self.assertRaises(InvalidSignature):
                accept({**self.cap, field: "replaced"}, self.now, self.now)
        # Algorithms MUST be pre-sorted before signing and verified directly without re-sorting.
        unsorted_subject = deepcopy(self.subject)
        unsorted_subject["algorithms"] = ["x-b", "x-a"]
        with self.assertRaises(InvalidSignature):
            accept({**self.cap, "endpoint_subject": unsorted_subject}, self.now, self.now)
        holder = self.cases["reconfirmation_holder"]["carrier"]
        validator = Draft202012Validator({"$ref": base + "endpoint_reconfirmation_exchange_request_body"}, registry=registry)
        validator.validate(holder)
        returned = dict(holder, candidate_digest=digest(candidate), candidate_pop_signature=self.cap["candidate_pop_signature"])
        validator.validate(returned)
        response = Draft202012Validator({"$ref": base + "endpoint_reconfirmation_response_body"}, registry=registry)
        self.assertTrue(any(e.validator == "additionalProperties" for e in response.iter_errors({"candidate_digest": digest(candidate)})))
        for field in ("candidate_digest", "candidate_pop_signature"):
            self.assertFalse(validator.is_valid({k: v for k, v in returned.items() if k != field}))
        with self.assertRaises(InvalidSignature):
            public_key.verify(urlsafe_b64decode(returned.pop("holder_signature") + "=="),
                              message("reconfirmation_holder", returned))

    def test_delegation_and_expiry(self):
        key = verify_path(self.anchor, [self.cap], self.now)
        check(key == self.subject["signing_key"])
        with self.assertRaises(ValueError):
            verify_path(self.anchor, [self.cap], datetime.fromisoformat(self.cap["expires_at"]))
        with self.assertRaises(InvalidSignature):
            verify_path(self.anchor, [dict(self.cap, device_generation=2)], self.now)
        child = deepcopy(self.cap)
        child.update(delegation_depth=2, issuer_device_id=self.subject["device_id"])
        child["endpoint_subject"].update(device_id=self.subject["device_id"][:-1] + "3",
                                         signing_key=self.anchor["anchor_signing_key"])
        def sign(seed, domain, obj):
            sk = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
            return urlsafe_b64encode(sk.sign(message(domain, obj))).rstrip(b"=").decode()
        del child["issuer_signature"], child["candidate_pop_signature"]
        child["candidate_pop_signature"] = sign(2, "capability_candidate_pop", child)
        child["issuer_signature"] = sign(3, "endpoint_capability_cert", child)
        path = [self.cap, child]
        verify_path(self.anchor, path, self.now)
        with self.assertRaises(ValueError):
            verify_path(self.anchor, path, self.now, {self.subject["device_id"]})
        for kind in ("human_device", "owned_agent_runtime"):
            with self.assertRaises(ValueError):
                verify_path(self.anchor, path + [{"endpoint_subject": {"kind": kind}}], self.now)

    def test_policy_rollback_quorum_and_same_revision_fork(self):
        initial = self.anchor["initial_recovery_policy"]
        update = self.cases["recovery_policy_cert"]["carrier"]
        check_policy(initial, update, "did_root", [], 1, digest(initial))
        restrictive = dict(initial, methods=[dict(kind="device_quorum", min_device_count=2,
                                                   member_ids=["a", "b", "c"])])
        proposed = dict(update, previous_policy_digest=digest(restrictive))
        check_policy(restrictive, proposed, "device_quorum", ["a", "c"], 1, digest(restrictive))
        for method, votes, version, known in [
            ("did_root", [], 1, restrictive), ("recovery_unlock", [], 1, restrictive),
            ("trusted_recovery_service", [], 1, restrictive), ("device_quorum", ["a", "a"], 1, restrictive),
            ("device_quorum", ["a", "b"], 2, restrictive), ("device_quorum", ["a", "b"], 1, initial)
        ]:
            with self.assertRaises(ValueError):
                check_policy(restrictive, proposed, method, votes, version, digest(known))

    def test_five_leaf_paths(self):
        key = verify_path(self.anchor, [self.cap], self.now)
        actor = (self.anchor["account_id"], "human_device", self.subject["device_id"], key)
        for path in ("genesis", "add", "update", "commit", "external"):
            check_leaf(path, actor, actor, key, "a", "a", 1, 2)
            for other, binding in [(actor, "b"), (("other", *actor[1:]), "a"),
                                   ((*actor[:3], "untrusted"), "a"),
                                   ((actor[0], "owned_agent_runtime", *actor[2:]), "a")]:
                with self.assertRaises(ValueError):
                    check_leaf(path, actor, other, key, binding, "a", 1, 2)

    def test_history_and_known_fence(self):
        check_commit(1, 2, 4, 5, "original", "original")
        for time, pos, key in [(0, 4, "original"), (2, 5, "original"), (2, 3, "forged")]:
            with self.assertRaises(ValueError):
                check_commit(1, time, pos, 5, "original", key)

    def test_wire_fact_requires_bundle(self):
        schemas = [document(path) for path in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in schemas)
        uri = "https://arkret.org/v1/schemas/authority-commit-operations.schema.json#/$defs/account_device_historical_signer_fact"
        validator = Draft202012Validator({"$ref": uri}, registry=registry)
        fact = document("fixtures/signer-key-historical-coordinate-fixture.json")[
            "foreign_human_historical_signer_delivery"]["crypto_transcript"]["fact"]
        validator.validate(fact)
        del fact["endpoint_bundle_ref"]
        self.assertFalse(validator.is_valid(fact))

    def test_three_successive_recoveries_and_missing_prefix(self):
        from tools.generators.lib.realm_actor_contract import native_recovery_fixture, verify_native_recovery
        from tools.generators.lib.realm_actor_contract import station_resolution

        # Use a real fixture log, including its genesis SCID and witness signatures.
        history = native_recovery_fixture(seed_offset=20, station_endpoint="https://governor.example/")
        history["log_entries"] = history["log_entries"][:1]
        history["witness_records"] = history["witness_records"][:1]
        verify_native_recovery(history)
        evidence = station_resolution(history)["method_history_evidence"]
        root = Ed25519PrivateKey.from_private_bytes(bytes([90]) * 32)
        account = dict(self.anchor["account_id"], principal_id="ak:did_core:webvh:" + history["scid"])
        method = history["log_entries"][0]["parameters"]["updateKeys"][0]
        kid = "did:key:" + method + "#" + method

        def sign(sk, domain, body):
            return urlsafe_b64encode(sk.sign(message(domain, body))).rstrip(b"=").decode()

        entries = []
        for g in range(1, 5):
            sk = Ed25519PrivateKey.from_private_bytes(bytes([g + 10]) * 32)
            cert = deepcopy(self.anchor)
            del cert["authority_proof"], cert["anchor_device_pop_signature"]
            cert.update(account_id=account, device_generation=g,
                        anchor_device_id=cert["anchor_device_id"][:-1] + str(g),
                        anchor_signing_key=urlsafe_b64encode(sk.public_key().public_bytes_raw()).rstrip(b"=").decode())
            if entries:
                previous = entries[-1]["certificate"]
                cert["previous_generation_cert_digest"] = digest(previous)
                cert["previous_policy_digest"] = digest(previous["initial_recovery_policy"])
            cert["anchor_device_pop_signature"] = sign(sk, "generation_anchor_pop", cert)
            cert["authority_proof"] = dict(method="did_root", signer_kids=[kid], device_witnesses=[])
            cert["authority_proof"]["signatures"] = [sign(root, "account_generation_cert", cert)]
            entries.append(dict(certificate=cert, policy_updates=[]))

        def replay(chain, known):
            prior = None
            for number, entry in enumerate(chain, 1):
                cert = entry["certificate"]
                check(cert["account_id"] == account and cert["device_generation"] == number)
                check(known.get(number, digest(cert)) == digest(cert))
                check(cert["previous_generation_cert_digest"] == (digest(prior) if prior else None))
                policy = prior["initial_recovery_policy"] if prior else None
                check(cert["previous_policy_digest"] == (digest(policy) if policy else None))
                if policy:
                    check({"kind": "did_root"} in policy["methods"])
                unsigned = deepcopy(cert)
                sig, = unsigned["authority_proof"].pop("signatures")
                check(unsigned["authority_proof"]["signer_kids"] == [kid])
                root.public_key().verify(urlsafe_b64decode(sig + "=="), message("account_generation_cert", unsigned))
                del unsigned["authority_proof"]
                pop = unsigned.pop("anchor_device_pop_signature")
                public(unsigned["anchor_signing_key"]).verify(urlsafe_b64decode(pop + "=="),
                                                           message("generation_anchor_pop", unsigned))
                prior = cert
            return prior

        schemas = [document(path) for path in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in schemas)
        schema = document("schemas/endpoint-auth-bundle.schema.json")
        bundle = dict(account_id=account, did_webvh_control_proof=evidence, generation_entries=entries,
                      capability_certificates=[])
        Draft202012Validator(schema, registry=registry).validate(bundle)
        self.assertEqual(replay(entries, {})["device_generation"], 4)
        for missing in (entries[-1:], entries[:2] + entries[3:]):
            with self.assertRaises(ValueError):
                replay(missing, {})
        with self.assertRaises(ValueError):
            replay(entries, {2: digest(entries[0]["certificate"])})
        altered = deepcopy(entries)
        altered[-1]["certificate"]["initial_recovery_policy"]["custody_mode"] = "enterprise_custodial"
        with self.assertRaises(InvalidSignature):
            replay(altered, {})

    def test_offline_handover_needs_fresh_pop(self):
        # A new issuer can sign the old endpoint key but cannot reuse a generation-one PoP.
        new = dict(self.anchor, device_generation=2)
        cap = dict(self.cap, device_generation=2)
        del cap["issuer_signature"]
        issuer = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
        cap["issuer_signature"] = urlsafe_b64encode(
            issuer.sign(message("endpoint_capability_cert", cap))).rstrip(b"=").decode()
        with self.assertRaises(InvalidSignature):
            verify_path(new, [cap], self.now)
        del cap["issuer_signature"], cap["candidate_pop_signature"]
        device = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
        cap["candidate_pop_signature"] = urlsafe_b64encode(
            device.sign(message("capability_candidate_pop", cap))).rstrip(b"=").decode()
        cap["issuer_signature"] = urlsafe_b64encode(
            issuer.sign(message("endpoint_capability_cert", cap))).rstrip(b"=").decode()
        self.assertEqual(verify_path(new, [cap], self.now), self.subject["signing_key"])

    def test_finite_authorization_transitions(self):
        from tools.formal.endpoint_auth import explore_authorization

        states = explore_authorization()
        self.assertTrue(any(s.generation == 4 and s.revision == 3 and s.frozen for s in states))
        self.assertTrue(any(s.generation == 4 and not s.pending and not s.revoked for s in states))


class AdmissionProjectionTests(unittest.TestCase):
    def test_admission_and_snapshot_conditions(self):
        from tools.pipeline.device_authorization import BRANCHES
        payload = document("schemas/event-payload.schema.json")["$defs"]["device_authorize_payload"]
        state = document("schemas/current-state.schema.json")["$defs"]
        retained = state["device_authorization_value"]
        self.assertNotIn("applet_id", retained["properties"])
        self.assertEqual(len(BRANCHES), 4)
        for kind, (_, _, required, transient) in BRANCHES.items():
            for model in (payload, retained):
                with self.subTest(kind=kind, snapshot=model is not payload):
                    rule, = (r["then"] for r in model["allOf"]
                             if r["if"]["properties"]["authorization_binding_kind"]["const"] == kind)
                    self.assertNotIn("device_signature", model["required"])
                    self.assertEqual("device_signature" in rule["required"], kind == "accepted_device")
                    expected = required + (transient if model is payload else ())
                    self.assertEqual(set(rule["required"]), set(expected))
                    self.assertTrue(set(expected) <= model["properties"].keys())
                    validation = Draft202012Validator({k: v for k, v in rule.items() if k != "properties"})
                    valid = dict.fromkeys(expected, True)
                    self.assertTrue(validation.is_valid(valid))
                    for key in expected:
                        self.assertFalse(validation.is_valid({k: v for k, v in valid.items() if k != key}))
                    for key in ("endpoint_capability_certificate", "account_generation_certificate",
                                "recovery_session_id", "pairing_proof_context", "applet_id"):
                        if key in model["properties"] and key not in expected:
                            self.assertFalse(validation.is_valid(dict(valid, **{key: True})))

    def test_registration_certificate_original_signatures_and_fields(self):
        fixture = document("fixtures/pcr-genesis-fixture.json")
        payload = fixture["founding_authorize"]["payload"]
        cert = deepcopy(payload["account_generation_certificate"])
        self.assertEqual(cert["account_id"], fixture["initial_recovery_policy"]["account_id"])
        self.assertEqual(cert["anchor_device_id"], payload["device_id"])
        self.assertEqual(cert["anchor_algorithms"], payload["algorithms"])
        self.assertEqual(cert["device_generation"], 1)
        method = fixture["principal_registration_anchor_evidence"]["derivations"]["root_verification_method"]
        self.assertEqual(cert["authority_proof"]["signer_kids"], [method])
        _, root_key = decode_did_key_ed25519_raw32(method.split("#", 1)[0])
        signature, = cert["authority_proof"].pop("signatures")
        Ed25519PublicKey.from_public_bytes(root_key).verify(
            urlsafe_b64decode(signature + "=="), message("account_generation_cert", cert))
        del cert["authority_proof"]
        pop = cert.pop("anchor_device_pop_signature")
        public(cert["anchor_signing_key"]).verify(
            urlsafe_b64decode(pop + "=="), message("generation_anchor_pop", cert))
