"""Release closure regressions for rulings 0801, 0802, 0805, 0808, and 0809."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import load_der_public_key
from jsonschema import Draft202012Validator

from tools.artifact_lint.core import ARTIFACTS, Lint, TOOLS_ROOT, build_schema_registry
from tools.artifact_lint.naming import enumerate_schema_properties
from tools.artifact_lint.prose_field_tables import check_prose_field_tables
from tools.checks.check_naming_coverage import historical_regressions, measure_rule_contract


def _independent_jcs(value: object) -> bytes:
    """Standalone RFC 8785 canonical JSON encoder for protocol objects (no floats)."""
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(value, list):
        return b"[" + b",".join(_independent_jcs(item) for item in value) + b"]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        body = b",".join(
            _independent_jcs(k) + b":" + _independent_jcs(v) for k, v in items
        )
        return b"{" + body + b"}"
    raise TypeError(f"unsupported JCS type: {type(value)!r}")


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    if _b64u_encode(decoded) != text:
        raise ValueError("non-canonical base64url")
    return decoded


def _resolve_ptr(doc: object, ptr: str) -> object:
    cur = doc
    for part in ptr.lstrip("#/").split("/"):
        if not part:
            continue
        token = part.replace("~1", "/").replace("~0", "~")
        cur = cur[int(token)] if isinstance(cur, list) else cur[token]
    return cur


class ReleaseClosure0801To0809Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema_registry = build_schema_registry()
        cls.schemas = {
            p.name: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ARTIFACTS / "schemas").glob("*.schema.json"))
        }
        cls.proof_registry = json.loads(
            (ARTIFACTS / "registry" / "proof-context-registry.json").read_text(
                encoding="utf-8"
            )
        )
        cls.crypto_fixture = json.loads(
            (ARTIFACTS / "fixtures" / "crypto-signature-fixture.json").read_text(
                encoding="utf-8"
            )
        )

    def _validator(self, file_name: str, fragment: str = "#") -> Draft202012Validator:
        schema = self.schemas[file_name]
        ref = schema["$id"] if fragment in ("", "#") else schema["$id"] + fragment
        return Draft202012Validator({"$ref": ref}, registry=self.schema_registry)

    def test_0801_non_http_signature_hosts_and_independent_proof_reader(self) -> None:
        registered_contexts = {row["context"] for row in self.proof_registry["contexts"]}
        registered_domains = {
            row["domain"]: row for row in self.proof_registry["domain_separations"]
        }

        declared_hosts: set[str] = set()

        def walk(node: object) -> None:
            if isinstance(node, dict):
                for key in ("x-arkret-signature-domain", "x-arkret-proof-context"):
                    if key in node:
                        declared_hosts.add(node[key])
                for item in node.get("x-arkret-proof-contexts", []):
                    declared_hosts.add(item)
                for child in node.values():
                    walk(child)
            elif isinstance(node, list):
                for child in node:
                    walk(child)

        for schema in self.schemas.values():
            walk(schema)

        self.assertGreaterEqual(len(declared_hosts), 20)
        unregistered = declared_hosts - (registered_contexts | set(registered_domains))
        self.assertEqual(unregistered, set())

        # Independent zero-generator-import verification of every detached_signature KAT.
        kats = self.crypto_fixture["transcript_kats"]
        verified_count = 0
        for domain, row in registered_domains.items():
            if row["primitive"] != "detached_signature":
                continue
            desc = row["transcript_descriptor"]
            case = kats[domain]
            if "source_carrier" in case:
                src_file, src_ptr = case["source_carrier"].split("#", 1)
                carrier = copy.deepcopy(
                    _resolve_ptr(
                        json.loads((ARTIFACTS / src_file).read_text(encoding="utf-8")),
                        src_ptr,
                    )
                )
            else:
                carrier = copy.deepcopy(case["carrier"])

            # Reconstruct preimage strictly from descriptor rules without importing transcript.py.
            unsigned = copy.deepcopy(carrier)
            for strip in desc["stripped_fields"]:
                parent_ptr, _, leaf_key = strip.rpartition("/")
                del _resolve_ptr(unsigned, parent_ptr)[leaf_key]

            ctx = case["context"]
            bindings = desc["injected_context_bindings"]

            def eval_binding(expr: str) -> object:
                if expr.startswith("@"):
                    return ctx[expr[1:]]
                if expr == "$domain":
                    return domain
                if expr == "$algorithm":
                    return "Ed25519"
                if expr == "$digest":
                    return "sha256:" + hashlib.sha256(_independent_jcs(unsigned)).hexdigest()
                if expr.startswith("$unsigned"):
                    return _resolve_ptr(unsigned, expr[len("$unsigned"):])
                if expr.startswith("$omit:"):
                    omitted = set(expr[6:].split(","))
                    return {k: v for k, v in carrier.items() if k not in omitted}
                if expr.startswith("$auth:"):
                    omitted = set(expr[6:].split(","))
                    return {k: v for k, v in carrier["requester_authorization"].items() if k not in omitted}
                return _resolve_ptr(carrier, expr)

            if not bindings:
                projected_obj = unsigned
            elif "" in bindings:
                projected_obj = eval_binding(bindings[""])
            else:
                projected_obj = {}
                for out_name, expr in bindings.items():
                    if out_name.endswith("?") and expr[1:] not in carrier:
                        continue
                    projected_obj[out_name.rstrip("?")] = eval_binding(expr)

            body = _independent_jcs(projected_obj)
            encoding = desc["preimage_encoding"]
            if encoding == "jcs_binding_object":
                msg = body
            elif encoding == "nul_prefixed_jcs":
                msg = domain.encode("ascii") + bytes([0]) + body
            elif encoding == "domain_prefixed_jcs":
                msg = domain.encode("utf-8") + b"\n" + body
            else:
                self.fail(f"unexpected preimage_encoding {encoding}")

            self.assertEqual(hashlib.sha256(msg).hexdigest(), case["input_sha256"], domain)
            key_bytes = bytes.fromhex(case["public_key_hex"])
            sig_bytes = bytes.fromhex(case["signature_hex"])
            if desc["allowed_algorithms"] == ["Ed25519"]:
                Ed25519PublicKey.from_public_bytes(key_bytes).verify(sig_bytes, msg)
            else:
                pub = load_der_public_key(key_bytes)
                self.assertIsInstance(pub, EllipticCurvePublicKey)
                r = int.from_bytes(sig_bytes[:32], "big")
                s = int.from_bytes(sig_bytes[32:], "big")
                pub.verify(encode_dss_signature(r, s), msg, ECDSA(SHA256()))
            verified_count += 1

        self.assertEqual(verified_count, len([
            r for r in registered_domains.values() if r["primitive"] == "detached_signature"
        ]))

    def test_0801_recover_window_and_copied_signature_runtime_three_checks(self) -> None:
        sk = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        pk_b64 = _b64u_encode(sk.public_key().public_bytes_raw())
        expected_thumbprint = hashlib.sha256(sk.public_key().public_bytes_raw()).hexdigest()
        db_lookups = 0

        def verify_recover_request(req: dict, now_ms: int) -> tuple[int, str]:
            nonlocal db_lookups
            required = {
                "purpose",
                "target_service_id",
                "account_id",
                "request_id",
                "issued_at_ms",
                "holder_public_key",
                "signature",
            }
            if not required <= set(req) or "key_id" in req:
                return (400, "schema_violation")
            # Window check BEFORE any DB lookup: issued_at - 30_000ms <= now < issued_at + 60_000ms
            age_ms = now_ms - req["issued_at_ms"]
            if age_ms >= 60_000 or age_ms < -30_000:
                return (401, "signature_window_invalid")
            pub_raw = _b64u_decode(req["holder_public_key"])
            derived_key_fp = hashlib.sha256(pub_raw).hexdigest()
            unsigned = {
                k: req[k]
                for k in ("purpose", "target_service_id", "account_id", "request_id", "issued_at_ms")
            }
            preimage = b"ak.account_erasure_recover_proof.v1\n" + _independent_jcs(unsigned)
            try:
                Ed25519PublicKey.from_public_bytes(pub_raw).verify(
                    _b64u_decode(req["signature"]), preimage
                )
            except (InvalidSignature, ValueError):
                return (401, "signature_invalid")
            db_lookups += 1
            return (200, derived_key_fp)

        issued_ms = 1_760_000_000_000
        unsigned_req = {
            "purpose": "account_erasure_recover",
            "target_service_id": "ak:did_core:web:coauth.example",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:station.example",
            },
            "request_id": "ak:request:019a0000-0000-7000-8000-000000000001",
            "issued_at_ms": issued_ms,
        }
        sig = _b64u_encode(
            sk.sign(b"ak.account_erasure_recover_proof.v1\n" + _independent_jcs(unsigned_req))
        )
        valid_req = dict(unsigned_req, holder_public_key=pk_b64, signature=sig)

        # +60_000ms and -30_001ms reject with 401 and ZERO DB lookups
        self.assertEqual(verify_recover_request(valid_req, issued_ms + 60_000), (401, "signature_window_invalid"))
        self.assertEqual(verify_recover_request(valid_req, issued_ms - 30_001), (401, "signature_window_invalid"))
        self.assertEqual(db_lookups, 0)
        # Self-reported key_id is rejected
        self.assertEqual(verify_recover_request(dict(valid_req, key_id="attacker"), issued_ms), (400, "schema_violation"))
        self.assertEqual(db_lookups, 0)
        # +59_999ms and -30_000ms pass and derive thumbprint from attached public key
        self.assertEqual(verify_recover_request(valid_req, issued_ms + 59_999), (200, expected_thumbprint))
        self.assertEqual(verify_recover_request(valid_req, issued_ms - 30_000), (200, expected_thumbprint))
        self.assertEqual(db_lookups, 2)

        # Runtime 3-check for copied_signature_source (reconfirmation device_signature)
        def verify_copied_signature(source_verified: bool, src_coords: tuple, dst_coords: tuple, src_sig: str, dst_sig: str) -> bool:
            return source_verified and src_coords == dst_coords and src_sig == dst_sig

        coords = ("ak:did_core:web:alice.example", 2, "ak:device:019a0000-0000-7000-8000-000000000001")
        self.assertTrue(verify_copied_signature(True, coords, coords, sig, sig))
        self.assertFalse(verify_copied_signature(False, coords, coords, sig, sig))
        self.assertFalse(verify_copied_signature(True, coords, (coords[0], 3, coords[2]), sig, sig))
        self.assertFalse(verify_copied_signature(True, coords, coords, sig, "A" * 86))

    def test_0802_vector_assertions_non_empty_and_gate_bundles_disjoint(self) -> None:
        vec_reg = json.loads(
            (ARTIFACTS / "registry" / "vector-registry.json").read_text(encoding="utf-8")
        )
        gating = [row for row in vec_reg["vectors"] if not row.get("non_gating_reason")]
        self.assertGreaterEqual(len(gating), 20)
        non_empty = 0
        for row in gating:
            fixture_names = list(row.get("applies_to_fixtures", [])) + [
                ref.split("spec/v1/artifacts/fixtures/", 1)[1].split("#", 1)[0]
                for ref in row.get("source_refs", [])
                if ref.startswith("spec/v1/artifacts/fixtures/")
            ]
            if fixture_names:
                doc = json.loads((ARTIFACTS / "fixtures" / fixture_names[0]).read_text(encoding="utf-8"))
                self.assertTrue(bool(doc))
                non_empty += 1
        self.assertGreaterEqual(non_empty, 20)

        contract = json.loads(
            (ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8")
        )
        bundles = {
            b["operation_bundle_id"]: [
                m["operation_id"] if isinstance(m, dict) else m for m in b["members"]
            ]
            for b in contract["operation_registry"]["operation_bundles"]
        }
        gate_ids = [
            bid for bid in bundles if "account_gate_" in bid
        ]
        self.assertGreaterEqual(len(gate_ids), 4)
        seen_ops: set[str] = set()
        for bid in gate_ids:
            ops = bundles[bid]
            self.assertEqual(len(ops), len(set(ops)), f"duplicate op in {bid}")
            self.assertTrue(seen_ops.isdisjoint(ops), f"overlap in {bid}")
            seen_ops.update(ops)

    def test_0805_reachable_encrypted_slots_and_relation_mutual_exclusion(self) -> None:
        discovered_slots: set[tuple[str, str]] = set()

        for file_name, doc in self.schemas.items():
            local_envelope_defs = {
                f"#/$defs/{def_name}"
                for def_name, def_body in doc.get("$defs", {}).items()
                if "encrypted-envelope.schema.json" in json.dumps(def_body)
            }

            def scan_doc(node: object) -> None:
                if isinstance(node, dict):
                    props = node.get("properties")
                    if isinstance(props, dict):
                        for prop_name, prop_schema in props.items():
                            dumped = json.dumps(prop_schema)
                            if "encrypted-envelope.schema.json" in dumped or any(
                                ref in dumped for ref in local_envelope_defs
                            ):
                                discovered_slots.add((file_name, prop_name))
                    for child in node.values():
                        scan_doc(child)
                elif isinstance(node, list):
                    for child in node:
                        scan_doc(child)

            scan_doc(doc)

        for expected in (
            ("relation.schema.json", "encrypted_fields"),
            ("event-payload.schema.json", "encrypted_fields"),
            ("event-payload.schema.json", "encrypted_reason"),
            ("event-payload.schema.json", "encrypted_content"),
            ("event-payload.schema.json", "encrypted_payload"),
        ):
            self.assertIn(expected, discovered_slots)

        env = {
            "version": "1.0",
            "content_type": "application/vnd.arkret.relation-fields+json",
            "encryption_profile": "ak.encryption.epoch_content_aead.v1",
            "encryption_context": {
                "epoch": "1",
                "group_state_event_id": "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix",
                "content_key_salt": "A" * 43,
                "root_ref": "sha256:" + "1" * 64,
                "key_commitment": "sha256:" + "2" * 64,
                "protection": {
                    "root_refs": ["sha256:" + "1" * 64],
                    "blob_refs": [],
                    "backup_ids": ["ak:backup:019a0000-0000-7000-8000-000000000001"],
                },
            },
            "ciphertext": "Y2lwaGVydGV4dC1leGFtcGxlLTAwMQ",
        }
        rel_def_val = self._validator("relation.schema.json", "#/$defs/relation_definition")
        base_rel = {
            "relation_kind": "references",
            "from_ref": "ak:strand:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4",
            "to_ref": "ak:strand:AQdknt9AByYY2gb16KB093xeB4J8b02mTEd4Mt8z2rO-",
        }
        self.assertTrue(rel_def_val.is_valid({**base_rel, "fields": {"label": "x"}}))
        self.assertTrue(rel_def_val.is_valid({**base_rel, "encrypted_fields": env}))
        self.assertFalse(
            rel_def_val.is_valid({**base_rel, "fields": {"label": "x"}, "encrypted_fields": env})
        )

        # Update patch mutual exclusion
        upd_val = self._validator("event-payload.schema.json", "#/$defs/relation_update_payload")
        base_upd = {
            "primary_conflict_domain": {"domain_kind": "tuple", **base_rel},
            "expected_commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "relation_id": "ak:relation:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
        }
        self.assertTrue(upd_val.is_valid({**base_upd, "patch": {"encrypted_fields": env}}))
        self.assertTrue(
            upd_val.is_valid(
                {**base_upd, "patch": {"fields": {"$op": "unset"}, "encrypted_fields": env}}
            )
        )
        self.assertFalse(
            upd_val.is_valid(
                {**base_upd, "patch": {"fields.label": "leak", "encrypted_fields": env}}
            )
        )

        # Tombstone reason vs encrypted_reason mutual exclusion
        tomb_val = self._validator("event-payload.schema.json", "#/$defs/relation_tombstone_payload")
        reason_env = dict(env, content_type="text/plain")
        self.assertTrue(tomb_val.is_valid({**base_upd, "reason": "obsolete"}))
        self.assertTrue(tomb_val.is_valid({**base_upd, "encrypted_reason": reason_env}))
        self.assertFalse(
            tomb_val.is_valid({**base_upd, "reason": "obsolete", "encrypted_reason": reason_env})
        )

    def test_0808_full_naming_matrix_scope_shrinkage_and_recursive_walker(self) -> None:
        contract = measure_rule_contract()
        self.assertEqual(contract["rules"], 39)
        self.assertEqual(contract["full_coverage"], 39)
        self.assertEqual(contract["partial_coverage"], 0)
        self.assertEqual(contract["prose_only_count"], 0)
        self.assertEqual(contract["uncovered_count"], 0)

        matrix = json.loads(
            (TOOLS_ROOT / "data" / "naming" / "naming-rule-coverage-matrix.json").read_text(
                encoding="utf-8"
            )
        )
        downgraded = copy.deepcopy(matrix)
        downgraded["rules"][0]["coverage_level"] = "partial"
        self.assertTrue(any("downgraded" in r for r in historical_regressions(matrix, downgraded)))
        self.assertTrue(
            any(
                "scope shrinkage" in r
                for r in historical_regressions(
                    matrix,
                    matrix,
                    {"property_occurrences": 1000},
                    {"property_occurrences": 400},
                )
            )
        )

        # Recursive walker handles $ref cycles and conditional branch reordering identically.
        cyclic_a = {
            "$defs": {
                "node": {
                    "type": "object",
                    "properties": {
                        "node_id": {"type": "string"},
                        "child": {"$ref": "#/$defs/node"},
                    },
                }
            },
            "allOf": [
                {"if": {"properties": {"kind": {"const": "a"}}}, "then": {"properties": {"alpha_count": {"type": "integer"}}}},
                {"$ref": "#/$defs/node"},
            ],
        }
        cyclic_b = {
            "$defs": cyclic_a["$defs"],
            "allOf": list(reversed(cyclic_a["allOf"])),
        }
        names_a = {occ.name for occ in enumerate_schema_properties("cyclic.schema.json", cyclic_a)}
        names_b = {occ.name for occ in enumerate_schema_properties("cyclic.schema.json", cyclic_b)}
        self.assertEqual(names_a, {"node_id", "child", "kind", "alpha_count"})
        self.assertEqual(names_a, names_b)

    def test_0809_prose_tables_bounded_snapshot_continuation_and_numeric_bounds(self) -> None:
        lint = Lint()
        check_prose_field_tables(lint)
        self.assertEqual(lint.errors, [])

        # Two-page bounded_snapshot pagination with mid-flight insert + settle -> subscribe_after_cursor equivalence.
        initial_rows = {
            "req-1": {"request_id": "req-1", "state": "pending", "revision": 1},
            "req-2": {"request_id": "req-2", "state": "pending", "revision": 2},
            "req-3": {"request_id": "req-3", "state": "pending", "revision": 3},
        }
        frozen_snapshot = copy.deepcopy(list(initial_rows.values()))
        subscribe_after_cursor = 3
        live_rows = copy.deepcopy(initial_rows)
        stream_log: list[tuple[int, dict]] = []

        # Page 1 reads first 2 items from frozen snapshot cut=3
        page_1 = frozen_snapshot[:2]
        # Mid-flight: req-2 settles to approved (seq 4) and req-4 inserts as pending (seq 5)
        live_rows["req-2"] = {"request_id": "req-2", "state": "approved", "revision": 4}
        stream_log.append((4, copy.deepcopy(live_rows["req-2"])))
        live_rows["req-4"] = {"request_id": "req-4", "state": "pending", "revision": 5}
        stream_log.append((5, copy.deepcopy(live_rows["req-4"])))
        # Page 2 still reads from the frozen snapshot cut=3 and echoes subscribe_after_cursor=3
        page_2 = frozen_snapshot[2:]

        client_state = {row["request_id"]: row for row in page_1 + page_2}
        for seq, delta in stream_log:
            if seq > subscribe_after_cursor:
                prev = client_state.get(delta["request_id"])
                if prev is None or delta["revision"] > prev["revision"]:
                    client_state[delta["request_id"]] = delta

        self.assertEqual(client_state, live_rows)

        # uint64_decimal vs positive_uint64_decimal & *_count bounds
        u64 = self._validator("decimal-integers.schema.json", "#/$defs/uint64_decimal")
        pos_u64 = self._validator("decimal-integers.schema.json", "#/$defs/positive_uint64_decimal")
        self.assertTrue(u64.is_valid("0"))
        self.assertFalse(pos_u64.is_valid("0"))
        self.assertTrue(pos_u64.is_valid("1"))

        quorum = self._validator("high-risk-authority-proof.schema.json", "#/$defs/device_quorum_proof")
        sample_sig = {
            "device_id": "ak:device:019a0000-0000-7000-8000-000000000001",
            "proof": {
                "verification_method": "did:web:alice.example#key-1",
                "payload_digest": "sha256:" + "a" * 64,
                "created_at": "2026-10-01T00:00:00.000Z",
                "signature": "A" * 86,
            },
        }
        self.assertFalse(quorum.is_valid({"kind": "device_quorum", "min_device_count": 1, "signatures": [sample_sig]}))
        self.assertTrue(quorum.is_valid({"kind": "device_quorum", "min_device_count": 2, "signatures": [sample_sig]}))


if __name__ == "__main__":
    unittest.main()
