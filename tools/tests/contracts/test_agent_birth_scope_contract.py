"""Verify Agent birth requested_scope disclosure and Contact Agent producer history."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.checks.identity_clock import signed_window
from tools.generators.lib.native_proof import Ed25519PublicKey

from tools.artifact_lint import core
from tools.checks.check_contact_round_kat import (
    b64u,
    canonical_json,
    decode_did_key_ed25519_raw32,
    project_did_core,
    unb64u,
)


ARTIFACTS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
REQUESTED_SCOPE_DOMAIN = "ak.agent.requested_scope_commitment.v1"
CONTACT_CARRIERS = ("request", "response", "reject", "lineage_advance", "tombstone")


_consumption = Lock()


def requested_scope_digest(agent_id: str, controller_id: str, scope: dict) -> str:
    payload = canonical_json({"kind": REQUESTED_SCOPE_DOMAIN, "agent_id": agent_id,
                              "controller_principal_id": controller_id, "requested_scope": scope}).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def parse_ts(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def verify_private_birth_scope_disclosure(
    *,
    validator,
    disclosure: dict,
    controller_public_key: Ed25519PublicKey,
    verified_birth_source: dict | None,
    source_channel: str,
    transport_confidential: bool,
    expected_verifier_id: str,
    expected_audience: str,
    expected_request_id: str,
    expected_challenge: str,
    consumed_tuples: set[tuple[str, str, str]],
    now: datetime,
    current_methods: set[str],
) -> tuple[str, str]:
    """Verify §16 private birth scope disclosure without any public Agent DID Document."""
    if not transport_confidential:
        return ("reject", "public_or_non_confidential_channel_forbidden")
    if source_channel != "registered_verifier_birth_binding":
        return ("reject", "unauthorized_birth_commitment_source")
    if verified_birth_source is None:
        return ("reject", "missing_verified_birth_source")
    if not validator.is_valid(disclosure):
        return ("reject", "schema_violation")

    agent_account = verified_birth_source["agent_account_id"]
    controller_account = verified_birth_source["controller_account_id"]
    if agent_account["station_id"] != controller_account["station_id"]:
        return ("reject", "wrong_station_birth_binding")
    if verified_birth_source["owning_station_id"] != agent_account["station_id"]:
        return ("reject", "wrong_station_birth_binding")
    if (
        not verified_birth_source.get("accepted_provision_verified")
        or not verified_birth_source.get("accepted_pcr_genesis_verified")
        or not verified_birth_source.get("birth_signature_verified")
    ):
        return ("reject", "unverified_birth_binding")

    if (
        disclosure["agent_id"] != agent_account["principal_id"]
        or disclosure["controller_principal_id"] != controller_account["principal_id"]
    ):
        return ("reject", "identity_mismatch")
    if (
        disclosure["verifier_id"] != expected_verifier_id
        or disclosure["audience"] != expected_audience
        or disclosure["request_id"] != expected_request_id
        or disclosure["challenge"] != expected_challenge
    ):
        return ("reject", "verifier_or_audience_mismatch")

    issued_at = parse_ts(disclosure["issued_at"])
    expires_at = parse_ts(disclosure["expires_at"])
    window_seconds = (expires_at - issued_at).total_seconds()
    if window_seconds <= 0 or window_seconds > 300:
        return ("reject", "presentation_window_exceeds_300_seconds")

    unsigned = {k: v for k, v in disclosure.items() if k != "proofs"}
    payload_digest = "sha256:" + hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
    proof = disclosure["proofs"][0]
    if not issued_at <= now < expires_at or not signed_window("challenge_proof", parse_ts(proof["created_at"]), now):
        return ("reject", "proof_outside_window")
    if proof["verification_method"] not in current_methods:
        return ("reject", "controller_unavailable")
    proof_transcript = b"ak.agent_requested_scope_disclosure_proof.v1\n" + canonical_json(
        {
            "context": "ak.agent_requested_scope_disclosure_proof.v1",
            "payload_digest": payload_digest,
            "agent_id": disclosure["agent_id"],
            "controller_principal_id": disclosure["controller_principal_id"],
            "verifier_id": disclosure["verifier_id"],
            "audience": disclosure["audience"],
            "challenge": disclosure["challenge"],
            "verification_method": proof["verification_method"],
            "created_at": proof["created_at"],
        }
    ).encode("utf-8")
    try:
        controller_public_key.verify(unb64u(proof["signature"]), proof_transcript)
    except InvalidSignature:
        return ("reject", "proof_invalid")

    replay_key = (disclosure["verifier_id"], disclosure["request_id"], disclosure["challenge"])
    recomputed = requested_scope_digest(disclosure["agent_id"], disclosure["controller_principal_id"],
                                        disclosure["requested_scope"])
    if recomputed != verified_birth_source["requested_scope_digest"]:
        return ("reject", "requested_scope_digest_mismatch")

    with _consumption:
        if replay_key in consumed_tuples:
            return ("reject", "consumed_challenge_replay")
        consumed_tuples.add(replay_key)
    return ("accept", recomputed)


def evaluate_live_agent_session_ceiling(
    *,
    active_key_authorizations: dict[str, dict],
    authorization_ref: str,
    requested_session_actions: set[str],
    existing_session_ceiling: set[str] | None = None,
) -> tuple[str, set[str]]:
    """Live ceiling comes solely from exact active controller-signed ak.agent.key.authorize."""
    auth = active_key_authorizations.get(authorization_ref)
    if auth is None or auth["status"] != "active":
        return ("reject", set())
    allowed = set(auth["agent_key_scope"]["actions"])
    if not requested_session_actions.issubset(allowed):
        return ("reject", set())
    if existing_session_ceiling is not None and not requested_session_actions.issubset(existing_session_ceiling):
        return ("reject", set())
    return ("accept", set(requested_session_actions))


def verify_contact_historical_carrier(
    *,
    carrier_kind: str,
    evaluation_mode: str,
    expected_source_station_id: str | None,
    source_public_keys: dict[str, Ed25519PublicKey],
    signed_carrier: dict,
    signed_event: dict,
    revoked_producer_keys: set[str],
) -> tuple[str, str]:
    """Verify §2.3 five Contact carriers using source Station exact-Event confirmation."""
    if carrier_kind not in CONTACT_CARRIERS:
        return ("reject", "unknown_carrier")
    if expected_source_station_id is None:
        return ("defer", "missing_independent_source_station")

    source_key = source_public_keys.get(expected_source_station_id)
    if source_key is None or signed_carrier["issuer_station_id"] != expected_source_station_id:
        return ("reject", "wrong_source_station")

    unsigned_carrier = {k: v for k, v in signed_carrier.items() if k != "source_signature"}
    try:
        source_key.verify(unb64u(signed_carrier["source_signature"]), canonical_json(unsigned_carrier).encode("utf-8"))
    except InvalidSignature:
        return ("reject", "source_signature_invalid")

    if signed_carrier["bound_event_id"] != signed_event["event_id"]:
        return ("reject", "cross_event_descriptor_reuse")

    descriptor = signed_carrier["producer_signer"]
    if signed_event["proof"]["verification_method"] != descriptor["verification_method"]:
        return ("reject", "verification_method_mismatch")
    if signed_event["proof"]["binding_actor_id"] != signed_event["actor_id"]:
        return ("reject", "binding_actor_must_equal_event_actor")

    holder = signed_carrier["holder"]
    actor_account = signed_event["actor_id"]["account_id"]
    if actor_account["station_id"] != expected_source_station_id:
        return ("reject", "actor_not_on_source_station")

    method_did, sep, fragment = descriptor["verification_method"].partition("#")
    if not sep or not fragment or "#" in fragment:
        return ("reject", "invalid_verification_method_fragment")

    locator = descriptor.get("delegated_actor_did")
    executed_by = signed_event.get("executed_by")
    if holder["kind"] == "human":
        if executed_by is not None or locator is not None:
            return ("reject", "human_forbids_delegated_fields")
        if holder["account_id"] != actor_account or project_did_core(method_did) != actor_account["principal_id"]:
            return ("reject", "human_identity_mismatch")
    else:
        controller_account = holder["controller_account_id"]
        if holder["actor_id"] != signed_event["actor_id"]:
            return ("reject", "agent_actor_mismatch")
        if controller_account["station_id"] != actor_account["station_id"]:
            return ("reject", "controller_wrong_station")
        if executed_by is not None:
            if locator is None:
                return ("reject", "controller_device_requires_delegated_branch")
            if executed_by != {"kind": "account", "account_id": controller_account}:
                return ("reject", "executed_by_must_equal_controller_account")
            if project_did_core(locator) != actor_account["principal_id"]:
                return ("reject", "delegated_actor_did_mismatch")
            if project_did_core(method_did) != controller_account["principal_id"]:
                return ("reject", "controller_method_mismatch")
        else:
            if locator is not None:
                return ("reject", "runtime_requires_direct_branch")
            if project_did_core(method_did) != actor_account["principal_id"]:
                return ("reject", "runtime_method_base_mismatch")
            _, birth_raw32 = decode_did_key_ed25519_raw32(method_did)
            if fragment == method_did.removeprefix("did:key:"):
                return ("reject", "runtime_default_birth_fragment_forbidden")
            if unb64u(descriptor["public_key_base64url"]) == birth_raw32:
                return ("reject", "birth_key_substituted_for_runtime_key")

    if evaluation_mode == "live_write" and descriptor["public_key_base64url"] in revoked_producer_keys:
        return ("reject", "producer_key_revoked_for_new_write")

    producer_key = Ed25519PublicKey.from_public_bytes(unb64u(descriptor["public_key_base64url"]))
    event_transcript = canonical_json(
        {
            "event_id": signed_event["event_id"],
            "actor_id": signed_event["actor_id"],
            "executed_by": signed_event.get("executed_by"),
            "verification_method": signed_event["proof"]["verification_method"],
        }
    ).encode("utf-8")
    try:
        producer_key.verify(unb64u(signed_event["proof"]["signature"]), event_transcript)
    except InvalidSignature:
        return ("reject", "producer_signature_invalid")

    return ("accept", signed_event["event_id"])


class AgentBirthScopeAndContactHistoryTest(unittest.TestCase):
    def test_birth_scope_private_disclosure_and_live_key_expansion_without_public_did_doc(self) -> None:
        validator = core.schema_validator(
            ARTIFACTS / "schemas/agent-requested-scope-disclosure.schema.json", "#"
        )
        fixture = core.parse_json_file(ARTIFACTS / "fixtures/agent-vectors-fixture.json")
        case = next(row for row in fixture["cases"] if row["case_id"] == "agent_requested_scope_privacy")
        self.assertTrue(all("did:webvh history" not in item for item in case["assertions"]))

        controller_sk = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
        controller_pk = controller_sk.public_key()
        scope_a = {
            "actions": ["ak.event.read", "ak.self.committed_event.stream.subscribe.v1"],
            "resources": [{"kind": "operation", "operation": "ak.self.committed_event.stream.subscribe.v1"}],
        }
        agent_id = "ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        station_id = "ak:did_core:webvh:z6mkstationa"
        controller_id = "ak:did_core:webvh:z6mkcontroller"

        digest_a = requested_scope_digest(agent_id, controller_id, scope_a)
        verified_birth = {
            "owning_station_id": station_id,
            "agent_account_id": {"principal_id": agent_id, "station_id": station_id},
            "controller_account_id": {"principal_id": controller_id, "station_id": station_id},
            "accepted_provision_verified": True,
            "accepted_pcr_genesis_verified": True,
            "birth_signature_verified": True,
            "requested_scope_digest": digest_a,
        }

        unsigned = {
            "schema": "ak.schema.agent_requested_scope_disclosure.v1",
            "request_id": "ak:request:d8764019-0000-7000-8000-000000000000",
            "agent_id": agent_id,
            "controller_principal_id": controller_id,
            "requested_scope": scope_a,
            "verifier_id": "ak:did_core:webvh:z6mkverifier",
            "audience": "https://scope-verifier.example/agent-disclosure",
            "challenge": "ak.challenge.01964137000070008000000000000000",
            "issued_at": "2026-04-26T00:00:00.000Z",
            "expires_at": "2026-04-26T00:04:00.000Z",
        }
        payload_digest = "sha256:" + hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
        method = "did:webvh:z6mkcontroller:controller.example#device-1"
        proof_transcript = b"ak.agent_requested_scope_disclosure_proof.v1\n" + canonical_json(
            {
                "context": "ak.agent_requested_scope_disclosure_proof.v1",
                "payload_digest": payload_digest,
                "agent_id": agent_id,
                "controller_principal_id": controller_id,
                "verifier_id": unsigned["verifier_id"],
                "audience": unsigned["audience"],
                "challenge": unsigned["challenge"],
                "verification_method": method,
                "created_at": unsigned["issued_at"],
            }
        ).encode("utf-8")
        disclosure = {
            **unsigned,
            "proofs": [
                {
                    "verification_method": method,
                    "created_at": unsigned["issued_at"],
                    "signature": b64u(controller_sk.sign(proof_transcript)),
                }
            ],
        }

        def attempt(**changes):
            inputs = dict(
                validator=validator, disclosure=disclosure, controller_public_key=controller_pk,
                verified_birth_source=verified_birth, source_channel="registered_verifier_birth_binding",
                transport_confidential=True, expected_verifier_id=unsigned["verifier_id"],
                expected_audience=unsigned["audience"], expected_request_id=unsigned["request_id"],
                expected_challenge=unsigned["challenge"], now=parse_ts(unsigned["issued_at"]),
                current_methods={method}, consumed_tuples=set(),
            )
            return verify_private_birth_scope_disclosure(**{**inputs, **changes})

        proof, = disclosure["proofs"]
        wrong = dict(proof, verification_method=method + "-old")
        for proofs in ([], [proof, proof], [proof, wrong], [wrong, proof],
                       [dict(proof, audience=unsigned["audience"])],
                       [dict(proof, payload_digest=payload_digest)], [dict(proof, unknown=True)],
                       [dict(proof, jws="eyJhbGciOiJFZDI1NTE5In0.." + proof["signature"])],
                       [dict(proof, signature="bad")]):
            self.assertEqual(attempt(disclosure=dict(disclosure, proofs=proofs)), ("reject", "schema_violation"))
        for change in (
            dict(current_methods=set()), dict(current_methods={method + "-old"}),
            dict(expected_audience="https://wrong.example"), dict(expected_verifier_id=agent_id),
            dict(expected_challenge="another challenge"), dict(expected_request_id="different"),
            dict(now=parse_ts(unsigned["expires_at"])), dict(now=parse_ts("2026-04-26T00:04:00.001Z")), dict(now=parse_ts("2026-04-25T23:59:59.999Z")),
            dict(disclosure=dict(disclosure, expires_at="2026-04-26T00:05:00.001Z")),
            dict(verified_birth_source=dict(verified_birth, requested_scope_digest="sha256:" + "0" * 64)),
        ):
            failed = set()
            self.assertEqual(attempt(consumed_tuples=failed, **change)[0], "reject")
            self.assertFalse(failed)
        self.assertEqual(attempt(now=parse_ts("2026-04-26T00:01:00.000Z")), ("accept", digest_a))
        concurrent = set()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: attempt(consumed_tuples=concurrent), range(8)))
        self.assertEqual(results.count(("accept", digest_a)), 1)
        self.assertEqual(results.count(("reject", "consumed_challenge_replay")), 7)

        consumed: set[tuple[str, str, str]] = set()
        self.assertEqual(
            verify_private_birth_scope_disclosure(
                validator=validator,
                disclosure=disclosure,
                controller_public_key=controller_pk,
                verified_birth_source=verified_birth,
                source_channel="registered_verifier_birth_binding",
                transport_confidential=True,
                expected_verifier_id=unsigned["verifier_id"],
                expected_audience=unsigned["audience"],
                expected_request_id=unsigned["request_id"],
                expected_challenge=unsigned["challenge"],
                now=parse_ts(unsigned["issued_at"]), current_methods={method},
                consumed_tuples=consumed,
            ),
            ("accept", digest_a),
        )

        # Replay fails closed.
        self.assertEqual(
            verify_private_birth_scope_disclosure(
                validator=validator,
                disclosure=disclosure,
                controller_public_key=controller_pk,
                verified_birth_source=verified_birth,
                source_channel="registered_verifier_birth_binding",
                transport_confidential=True,
                expected_verifier_id=unsigned["verifier_id"],
                expected_audience=unsigned["audience"],
                expected_request_id=unsigned["request_id"],
                expected_challenge=unsigned["challenge"],
                now=parse_ts(unsigned["issued_at"]), current_methods={method},
                consumed_tuples=consumed,
            ),
            ("reject", "consumed_challenge_replay"),
        )

        # Missing source, self-reported digest, borrowed issuer-only read, wrong Station, and plaintext leakage fail.
        for channel, src, confidential, expected_reason in [
            ("registered_verifier_birth_binding", None, True, "missing_verified_birth_source"),
            ("self_reported_digest", verified_birth, True, "unauthorized_birth_commitment_source"),
            ("borrowed_issuer_only_projection", verified_birth, True, "unauthorized_birth_commitment_source"),
            ("service_local_row", verified_birth, True, "unauthorized_birth_commitment_source"),
            (
                "registered_verifier_birth_binding",
                {**verified_birth, "owning_station_id": "ak:did_core:webvh:z6mkotherstation"},
                True,
                "wrong_station_birth_binding",
            ),
            ("registered_verifier_birth_binding", verified_birth, False, "public_or_non_confidential_channel_forbidden"),
        ]:
            with self.subTest(reason=expected_reason, channel=channel):
                self.assertEqual(
                    verify_private_birth_scope_disclosure(
                        validator=validator,
                        disclosure=disclosure,
                        controller_public_key=controller_pk,
                        verified_birth_source=src,
                        source_channel=channel,
                        transport_confidential=confidential,
                        expected_verifier_id=unsigned["verifier_id"],
                        expected_audience=unsigned["audience"],
                        expected_request_id=unsigned["request_id"],
                        expected_challenge=unsigned["challenge"],
                        now=parse_ts(unsigned["issued_at"]), current_methods={method},
                        consumed_tuples=set(),
                    ),
                    ("reject", expected_reason),
                )

        # Birth scope A does not block fresh controller-signed key authorization A+B on a new session,
        # never widens an existing A-only session, and never revives a narrowed or revoked key.
        auth_table = {
            "ak:event:auth_a": {"status": "active", "agent_key_scope": {"actions": ["ak.event.read"]}},
            "ak:event:auth_ab": {
                "status": "active",
                "agent_key_scope": {"actions": ["ak.event.read", "ak.message.create"]},
            },
        }
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_a",
                requested_session_actions={"ak.message.create"},
            ),
            ("reject", set()),
        )
        # Old session cannot expand in place even after auth_ab exists.
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_ab",
                requested_session_actions={"ak.event.read", "ak.message.create"},
                existing_session_ceiling={"ak.event.read"},
            ),
            ("reject", set()),
        )
        # Fresh session under auth_ab legally obtains B beyond birth scope A.
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_ab",
                requested_session_actions={"ak.event.read", "ak.message.create"},
            ),
            ("accept", {"ak.event.read", "ak.message.create"}),
        )
        # Revoking auth_a and auth_ab rejects even birth-scope action A.
        auth_table["ak:event:auth_a"]["status"] = "revoked"
        auth_table["ak:event:auth_ab"]["status"] = "revoked"
        self.assertEqual(
            evaluate_live_agent_session_ceiling(
                active_key_authorizations=auth_table,
                authorization_ref="ak:event:auth_a",
                requested_session_actions={"ak.event.read"},
            ),
            ("reject", set()),
        )

    def test_contact_five_carriers_same_and_cross_station_agent_and_human_matrix(self) -> None:
        station_a_id = "ak:did_core:webvh:z6mkstationa"
        station_b_id = "ak:did_core:webvh:z6mkstationb"
        station_a_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
        station_b_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)
        source_keys = {
            station_a_id: station_a_sk.public_key(),
            station_b_id: station_b_sk.public_key(),
        }

        human_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x33]) * 32)
        runtime_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x44]) * 32)
        controller_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x55]) * 32)

        agent_did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        agent_core_id, birth_raw32 = decode_did_key_ed25519_raw32(agent_did)

        def build_case(branch: str, source_station_id: str, source_sk: Ed25519PrivateKey, event_id: str):
            human_account = {"principal_id": "ak:did_core:webvh:z6mkhuman", "station_id": source_station_id}
            controller_account = {"principal_id": "ak:did_core:webvh:z6mkctrl", "station_id": source_station_id}
            agent_account = {"principal_id": agent_core_id, "station_id": source_station_id}
            if branch == "human":
                actor_id = {"kind": "account", "account_id": human_account}
                executed_by = None
                holder = {"kind": "human", "account_id": human_account}
                method = "did:webvh:z6mkhuman:human.example#device-1"
                signer_sk = human_sk
                descriptor = {
                    "verification_method": method,
                    "public_key_base64url": b64u(signer_sk.public_key().public_bytes_raw()),
                }
            elif branch == "agent_runtime":
                actor_id = {"kind": "account", "account_id": agent_account}
                executed_by = None
                holder = {
                    "kind": "agent",
                    "actor_id": actor_id,
                    "controller_account_id": controller_account,
                }
                method = agent_did + "#runtime-1"
                signer_sk = runtime_sk
                descriptor = {
                    "verification_method": method,
                    "public_key_base64url": b64u(signer_sk.public_key().public_bytes_raw()),
                }
            else:
                actor_id = {"kind": "account", "account_id": agent_account}
                executed_by = {"kind": "account", "account_id": controller_account}
                holder = {
                    "kind": "agent",
                    "actor_id": actor_id,
                    "controller_account_id": controller_account,
                }
                method = "did:webvh:z6mkctrl:ctrl.example#device-1"
                signer_sk = controller_sk
                descriptor = {
                    "verification_method": method,
                    "public_key_base64url": b64u(signer_sk.public_key().public_bytes_raw()),
                    "delegated_actor_did": agent_did,
                }

            event_transcript = canonical_json(
                {
                    "event_id": event_id,
                    "actor_id": actor_id,
                    "executed_by": executed_by,
                    "verification_method": method,
                }
            ).encode("utf-8")
            signed_event = {
                "event_id": event_id,
                "actor_id": actor_id,
                **({"executed_by": executed_by} if executed_by is not None else {}),
                "proof": {
                    "verification_method": method,
                    "binding_actor_id": actor_id,
                    "signature": b64u(signer_sk.sign(event_transcript)),
                },
            }
            carrier_body = {
                "issuer_station_id": source_station_id,
                "bound_event_id": event_id,
                "holder": holder,
                "producer_signer": descriptor,
            }
            signed_carrier = {
                **carrier_body,
                "source_signature": b64u(source_sk.sign(canonical_json(carrier_body).encode("utf-8"))),
            }
            return signed_carrier, signed_event

        # Positive matrix across all 5 carriers, same-Station and cross-Station, and all 3 branches.
        for topology, src_station, src_sk in [
            ("same_station", station_a_id, station_a_sk),
            ("cross_station", station_b_id, station_b_sk),
        ]:
            for carrier_kind in CONTACT_CARRIERS:
                for branch in ("human", "agent_runtime", "agent_controller_device"):
                    with self.subTest(topology=topology, carrier=carrier_kind, branch=branch):
                        carrier, event = build_case(branch, src_station, src_sk, f"ak:event:{carrier_kind}_{branch}")
                        self.assertEqual(
                            verify_contact_historical_carrier(
                                carrier_kind=carrier_kind,
                                evaluation_mode="historical_replay",
                                expected_source_station_id=src_station,
                                source_public_keys=source_keys,
                                signed_carrier=carrier,
                                signed_event=event,
                                revoked_producer_keys=set(),
                            ),
                            ("accept", event["event_id"]),
                        )

        # Missing independent source evidence defers (non-authoritative pending).
        rt_carrier, rt_event = build_case("agent_runtime", station_a_id, station_a_sk, "ak:event:rt_1")
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="request",
                evaluation_mode="historical_replay",
                expected_source_station_id=None,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=set(),
            ),
            ("defer", "missing_independent_source_station"),
        )

        # Wrong source Station, cross-event descriptor reuse, wrong owner, and birth-key substitution fail closed.
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="request",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_b_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=set(),
            )[0],
            "reject",
        )
        other_event = {**deepcopy(rt_event), "event_id": "ak:event:different_event"}
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="lineage_advance",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=other_event,
                revoked_producer_keys=set(),
            ),
            ("reject", "cross_event_descriptor_reuse"),
        )

        # Birth key substituted for runtime key fails closed even if source Station signed it.
        birth_sk_fake = Ed25519PrivateKey.from_private_bytes(bytes([0x66]) * 32)
        _ = birth_sk_fake
        bad_rt_body = {
            **{k: v for k, v in deepcopy(rt_carrier).items() if k != "source_signature"},
        }
        bad_rt_body["producer_signer"]["public_key_base64url"] = b64u(birth_raw32)
        bad_rt_carrier = {
            **bad_rt_body,
            "source_signature": b64u(station_a_sk.sign(canonical_json(bad_rt_body).encode("utf-8"))),
        }
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="response",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=bad_rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=set(),
            ),
            ("reject", "birth_key_substituted_for_runtime_key"),
        )

        # Wrong owner in controller-device delegated branch fails closed.
        cd_carrier, cd_event = build_case("agent_controller_device", station_a_id, station_a_sk, "ak:event:cd_1")
        wrong_owner_event = deepcopy(cd_event)
        wrong_owner_event["executed_by"]["account_id"]["principal_id"] = "ak:did_core:webvh:z6mkwrongowner"
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="tombstone",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=cd_carrier,
                signed_event=wrong_owner_event,
                revoked_producer_keys=set(),
            ),
            ("reject", "executed_by_must_equal_controller_account"),
        )

        # Post-revocation: historical replay of pre-revocation confirmed Event still passes,
        # while a new live write with the revoked runtime key is rejected.
        revoked = {rt_carrier["producer_signer"]["public_key_base64url"]}
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="reject",
                evaluation_mode="historical_replay",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=revoked,
            ),
            ("accept", rt_event["event_id"]),
        )
        self.assertEqual(
            verify_contact_historical_carrier(
                carrier_kind="request",
                evaluation_mode="live_write",
                expected_source_station_id=station_a_id,
                source_public_keys=source_keys,
                signed_carrier=rt_carrier,
                signed_event=rt_event,
                revoked_producer_keys=revoked,
            ),
            ("reject", "producer_key_revoked_for_new_write"),
        )


if __name__ == "__main__":
    unittest.main()
