"""Cross-check published examples and operation-specific v1 boundaries."""

import json
import re
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


V1 = Path(__file__).resolve().parents[3] / "spec/v1"


def load(relative):
    return json.loads((V1 / "artifacts" / relative).read_text(encoding="utf-8"))


class WireBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {p.name: load("schemas/" + p.name) for p in (V1 / "artifacts/schemas").glob("*.json")}
        cls.registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in cls.docs.values() if "$id" in doc
        )
        cls.ops = {op["operation_id"]: op for op in load("registry/operation-registry.json")["operations"]}

    def validator(self, ref):
        path, _, pointer = ref.partition("#")
        uri = self.docs[Path(path).name]["$id"] + "#" + pointer
        return Draft202012Validator({"$ref": uri}, registry=self.registry)

    def test_profile_examples(self):
        prose = (V1 / "zh/discovery/profiles-presence.md").read_text(encoding="utf-8")
        examples = re.findall(r"```json schema=(\S+)\n(.*?)\n```", prose, re.S)
        self.assertGreaterEqual(len(examples), 6)
        for ref, raw in examples:
            with self.subTest(schema=ref):
                self.validator(ref).validate(json.loads(raw))

    def test_directory_proof_is_closed(self):
        validate = self.validator("mimi-interop.schema.json#/$defs/provider_directory/properties/proof")
        proof = dict(verification_method="did:web:example.org#sign", created_at="2026-01-01T00:00:00.000Z",
                     payload_digest="sha256:" + "a"*64, signature="A"*86)
        validate.validate(proof)
        for field in proof:
            self.assertFalse(validate.is_valid({k: v for k, v in proof.items() if k != field}))
        self.assertFalse(validate.is_valid(dict(proof, jws="signed")))

    def test_verification_method_width(self):
        for ref in ("event-envelope.schema.json#/$defs/proof/properties/verification_method",
                    "event-envelope.schema.json#/$defs/producer_event_proof/properties/verification_method",
                    "detached-object-signature.schema.json#/properties/verification_method"):
            validator = self.validator(ref)
            value = "did:web:example.org#".ljust(512, "a")
            validator.validate(value)
            for bad in (value + "a", "did:web:例子#sign", "did:web:site/path#sign"):
                self.assertFalse(validator.is_valid(bad), ref)

    def test_content_grant_not_endpoint_scope(self):
        rows = load("registry/capability-action-registry.json")["actions"]
        allowed = self.validator("capability-grant.schema.json#/properties/actions")
        endpoints = set(self.ops).intersection(row["action"] for row in rows)
        self.assertEqual(len(endpoints), 14)
        locator = "ak.self.invite_locator.read.list.v1"
        self.assertIn(locator, endpoints)
        self.assertTrue(next(row for row in rows if row["action"] == locator)["subject_only"])
        self.assertFalse(allowed.is_valid(["ak.member.compensate.leave"]))
        for row in rows:
            if row["action"] in endpoints or row.get("subject_only") or row.get("root_control_only"):
                self.assertFalse(allowed.is_valid(["ak.call.join", row["action"]]))
        allowed.validate(["ak.call.join", "ak.call.moderate", "ak.call.record", "ak.call.transcribe", "ak.mls.commit"])

    def test_mimi_post_headers(self):
        rooms = {"strand.command.update", "strand.command.notify", "message.command.submit",
                 "key_material.exchange.request"}
        writes = (rooms - {"strand.command.notify"}) | {"consent.command.request", "consent.command.update"}
        errors = {r["operation_id"]: r["operation_specific"]
                  for r in load("registry/operations-error-mapping.json")["operations"]}
        seen = set()
        for key, op in self.ops.items():
            if ".mimi." not in key or not op["http"].startswith("POST "):
                continue
            name = key.split(".mimi.")[1].removesuffix(".v1")
            seen.add(name)
            self.assertIn("service_signature", op["auth_requirements"])
            headers = [p["name"].lower() for p in op["http_binding"]["parameters"]
                       if p["in"] == "header" and p["required"]]
            self.assertEqual(headers.count("provider-id"), 1)
            self.assertEqual(headers.count("mimi-room-uri"), int(name in rooms))
            self.assertEqual(headers.count("idempotency-key"), int(name in writes))
            if name in writes:
                self.assertEqual(op["idempotency_mechanism"], "idempotency_key")
                self.assertTrue(op["retry_safe"])
                self.assertIn("duplicate_conflict", errors[key])
        self.assertEqual(seen, rooms | writes | {"identifier.read.lookup", "media.command.proxy_download"})

    def test_grant_and_queue_pages(self):
        base = "service-operation-dtos.schema.json#/$defs/"
        response = self.validator(base + "EffectiveGrantSnapshot")
        last = dict(grants=[], evaluated_at="2026-12-21T01:02:03.000Z", state_digest="sha256:" + "0"*64, has_more=False)
        response.validate(last)
        for change in ({"has_more": True}, {"next_cursor": "abc"}, {"has_more": True, "next_cursor": "abc"}):
            self.assertFalse(response.is_valid({**last, **change}))
        defs = self.docs["service-operation-dtos.schema.json"]["$defs"]
        for owner, field, maximum in (("EffectiveGrantSnapshot", "grants", 200),
                                      ("IdentityLogListResponseBody", "entries", 200),
                                      ("IdentityReceiptListResponseBody", "receipts", 200),
                                      ("DeviceMessagesGetResponseBody", "deliveries", 100)):
            self.assertEqual(defs[owner]["properties"][field]["maxItems"], maximum)
        self.assertEqual(defs["EffectiveGrantsRequestBody"]["properties"]["limit"],
                         dict(type="integer", minimum=1, maximum=200, default=100))

    def test_redaction_projection(self):
        events = load("registry/event-kind-registry.json")["event_kinds"]
        event = next(x for x in events if x["event_kind"] == "ak.redaction")
        writes = {w["state_family"]: w for w in event["state_writes"]}
        self.assertEqual(len(writes), 5)
        for family, condition in (("strand", "targets_strand"), ("relation", "targets_current_relation"),
                                  ("calendar_schedule_source", "targets_existing_calendar_source")):
            self.assertEqual(writes[family]["condition"], dict(kind=condition, field="payload.target_ref"))
        calendar = writes["calendar_schedule_source"]["state_projection"]["value_projection"]["members"]
        self.assertEqual({m["name"]: m["literal"] for m in calendar if "literal" in m},
                         dict(source=None, metadata_context=None))
        self.assertEqual(writes["relation"]["state_selector"]["components"],
                         [dict(kind="canonical_json", field="current.target_relation.primary_conflict_domain")])

    def test_sfu_answer_projection(self):
        kat = load("fixtures/crypto-signature-fixture.json")["transcript_kats"]["ak.media.sfu_answer.v1"]
        self.assertEqual(kat["carrier_schema_id"], "ak.schema.media_sfu_answer_binding.v1")
        self.validator("media-service-binding-operations.schema.json#/$defs/sfu_answer_binding").validate(kat["carrier"])

    def test_snapshot_first_and_continuation(self):
        cases = load("fixtures/detached-object-signature-kat-fixture.json")["cases"]
        manifest = next(r["host_object"] for r in cases if r["context"] == "ak.realm_snapshot_signature.v1")
        base = "realm-state-snapshot.schema.json#/$defs/"
        signed = self.validator(base + "signed_snapshot_first_response_body")
        own = self.validator(base + "self_snapshot_first_response_body")
        page = dict(snapshot_id=manifest["snapshot_id"], page_index=0, entries=[])
        cursor = "ak:cursor:YWJj"
        signed.validate(dict(manifest=manifest, page=page))
        signed.validate(dict(manifest=manifest, next_cursor=cursor))
        unsigned = {k: v for k, v in manifest.items() if k != "signature"}
        own.validate(dict(manifest=unsigned, page=page))
        for invalid in (dict(manifest=unsigned, page=page), dict(manifest=manifest),
                        dict(manifest=manifest, page=page, next_cursor=cursor),
                        dict(manifest=manifest, page=dict(page, page_index=1))):
            self.assertFalse(signed.is_valid(invalid))
        peer = self.validator("realm-join-intake.schema.json#/$defs/peer_bootstrap_response_body")
        continuation = dict(request_id="ak:request:019a0000-0000-7000-8000-000000000002", snapshot_page=page)
        peer.validate(continuation)
        self.assertFalse(peer.is_valid(dict(continuation, snapshot=dict(manifest=manifest, page=page))))
        self.assertFalse(peer.is_valid(dict(continuation, authority_bundle={})))

    def test_candidate_search_is_not_a_wire_option(self):
        validator = self.validator("search-service.schema.json")
        policy = dict(enabled_profile_refs=[], allowed_service_ids=[], data_classes=[])
        validator.validate(policy)
        val = load("profiles/conformance-profiles.json")
        for name in ("blind_index", "forward_private"):
            candidate = "ak.profile.search." + name + ".v1"
            self.assertIn(candidate, val["candidate_profiles"])
            self.assertNotIn(candidate, val["implementation_profiles"])
            self.assertFalse(validator.is_valid(dict(policy, enabled_profile_refs=[candidate])))
        self.assertFalse(validator.is_valid(dict(policy, data_classes=["blind_tokens"])))

    def test_search_shard_private_binding(self):
        from base64 import urlsafe_b64decode
        from hashlib import sha256
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
        from nacl.exceptions import CryptoError
        from tools.generators.lib.reference_json import jcs_bytes

        kat = load("fixtures/privacy-security-fixture.json")["search_shard_kat"]
        manifest = kat["decrypted_manifest"]
        self.validator("search-service.schema.json").validate(manifest)
        shard, = manifest["shards"]
        key = urlsafe_b64decode(shard["key_base64url"] + "=")
        nonce = urlsafe_b64decode(shard["nonce_base64url"])
        ciphertext = bytes.fromhex(kat["ciphertext_hex"])
        self.assertEqual("ak:blob:sha256:" + sha256(ciphertext).hexdigest(), shard["blob_ref"])
        aad = ["ak.search.index_manifest.v1", kat["account_id"], manifest["scope_ref"],
               manifest["index_generation"], shard["shard_key"], shard["format_id"]]
        self.assertEqual(jcs_bytes(aad).hex(), kat["aad_utf8_hex"])
        decrypt = crypto_aead_xchacha20poly1305_ietf_decrypt
        self.assertEqual(decrypt(ciphertext, jcs_bytes(aad), nonce, key).hex(), kat["plaintext_hex"])
        for index in range(len(aad)):
            with self.assertRaises(CryptoError):
                decrypt(ciphertext, jcs_bytes(aad[:index] + [None] + aad[index+1:]), nonce, key)

    def test_encrypted_register_guards(self):
        validator = self.validator("event-payload.schema.json#/$defs/account_data_set_payload")
        for suffix in ("read_receipt.preference", "reminder.id", "scheduled_send.id", "snooze.id",
                       "saved_item.a.b", "draft.a.b.c", "file_transfer.id", "search.index_manifest.id",
                       "sidecar.view_state.a.b.c"):
            self.assertFalse(validator.is_valid(dict(key="ak." + suffix, expected_server_revision="0",
                                                     body={"plaintext": "reject"})), suffix)
