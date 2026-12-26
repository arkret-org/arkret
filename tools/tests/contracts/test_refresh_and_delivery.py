"""Current admission boundaries with independent signatures and issuer state."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.artifact_lint.fixtures import websocket_signal_fixture_digest_error
from tools.generators.lib.session_grant_reference import (
    GrantError, IssuerLedger, RuntimeAuthorization, b64u, jcs_text, sign_dpop, strict_base64url, timestamp, verify_dpop,
)
from tools.tests.contracts.test_http_admission_and_continuation import MAPPING, REGISTRY, read, validator


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def wire(value):
    return jcs_text(value).encode()


def transcript(domain, value):
    return domain.encode() + b"\n" + wire(value)


KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
START = "2026-08-08T12:00:00.000Z"
LATER = "2026-08-08T12:03:00.000Z"
URI = "https://station.example/_arkret/gate/accounts/session-grants/refresh"
DTO = "schemas/service-operation-dtos.schema.json#/$defs/"


class ReceiptDelivery:
    """Durable sender model. Network attempts never mutate the signed original."""

    def __init__(self, service, image=None):
        import sqlite3

        self.service = service
        self.db = sqlite3.connect(":memory:")
        if image is not None:
            self.db.deserialize(image)
            return
        self.db.executescript("""
            CREATE TABLE originals(id PRIMARY KEY, body BLOB NOT NULL, outcome NOT NULL);
            CREATE TABLE awaiting(id PRIMARY KEY, trigger BLOB, subject BLOB);
            CREATE TABLE deliveries(id, destination, role, token UNIQUE, state, PRIMARY KEY(id, destination));
        """)

    def restart(self):
        image = self.db.serialize()
        self.db.close()
        return ReceiptDelivery(self.service, image)

    def enqueue(self, rid, destination, role):
        if destination != self.service:
            token = sha256(wire([self.service, rid, destination])).hexdigest()
            self.db.execute("INSERT OR IGNORE INTO deliveries VALUES(?,?,?,?, 'pending_delivery')",
                            (rid, destination, role, token))

    def seal(self, receipt, *, peers=None, origin=None, crash=False):
        rid = receipt["receipt_id"]
        with self.db:
            self.db.execute("INSERT INTO originals VALUES(?,?,?)", (rid, wire(receipt), receipt["outcome"]))
            if crash:
                raise InterruptedError
            if peers is not None:
                for peer in peers:
                    self.enqueue(rid, peer, "primary_fanout")
            elif origin:
                self.enqueue(rid, origin, "single_hop_feedback")
            else:
                self.db.execute("INSERT INTO awaiting VALUES(?,?,?)",
                                (rid, wire(receipt["trigger"]), wire(receipt["subject"])))

    def resolve_origin(self, origin):
        with self.db:
            for rid, in self.db.execute("SELECT id FROM awaiting").fetchall():
                self.enqueue(rid, origin, "single_hop_feedback")
                self.db.execute("DELETE FROM awaiting WHERE id=?", (rid,))
            stale = self.db.execute(
                """SELECT id, destination FROM deliveries
                   WHERE role='single_hop_feedback'
                     AND state IN ('pending_delivery', 'awaiting_origin_reverification')
                     AND destination != ?""",
                (origin,),
            ).fetchall()
            for rid, old_dest in stale:
                self.db.execute(
                    "UPDATE deliveries SET state='superseded_origin' WHERE id=? AND destination=?",
                    (rid, old_dest),
                )
                if origin == self.service:
                    token = sha256(wire([self.service, rid, origin])).hexdigest()
                    self.db.execute(
                        "INSERT OR REPLACE INTO deliveries VALUES(?,?,?,?, 'settled_local')",
                        (rid, origin, "single_hop_feedback", token),
                    )
                else:
                    self.enqueue(rid, origin, "single_hop_feedback")

    def pending(self):
        return self.db.execute("""SELECT id, destination, role, token, body
            FROM deliveries JOIN originals USING(id) WHERE state='pending_delivery' ORDER BY destination""").fetchall()

    def settle(self, row, result):
        if result in {"accepted", "duplicate"}:
            state = "delivered"
        elif result == "erasure_feedback_origin_superseded":
            state = "awaiting_origin_reverification"
        elif result in {"erasure_receipt_authority_invalid", "erasure_receipt_proof_invalid"}:
            state = "quarantined_rejected"
        elif result in {"duplicate_conflict", "schema_violation", "capability_denied"}:
            state = "quarantined_conflict"
        else:
            state = "pending_delivery"
        with self.db:
            self.db.execute("UPDATE deliveries SET state=? WHERE id=? AND destination=? AND state='pending_delivery'",
                            (state, row[0], row[1]))
        return self.db.execute("SELECT state FROM deliveries WHERE token=?", (row[3],)).fetchone()[0]


class EventGovernorNode:
    """Reference Realm governance node tracking event-branch erasure propagation across handoff."""

    def __init__(self, service_id):
        self.service_id = service_id
        self.role = "replica"
        self.frozen = False
        self.superseded = False
        self.replay_slots = {}
        self.ledger = None

    def start_propagation(self, t_start, affected_peers, lower_bounds, self_receipts):
        self.role = "governor"
        self.ledger = dict(
            t_start=t_start,
            origin_at_start=self.service_id,
            affected_peers=sorted(affected_peers),
            lower_bounds={k: sorted(v) for k, v in lower_bounds.items()},
            accepted={
                (r["issuer_id"], r["receipt_id"]): deepcopy(r)
                for r in self_receipts
            },
        )

    def _canonical_ledger_bytes(self, state):
        return wire(dict(
            t_start=state["t_start"],
            origin_at_start=state["origin_at_start"],
            affected_peers=state["affected_peers"],
            lower_bounds=state["lower_bounds"],
            accepted=sorted(state["accepted"].values(), key=lambda r: (r["issuer_id"], r["receipt_id"])),
        ))

    def freeze_for_handoff(self):
        assert self.role == "governor" and not self.superseded
        self.frozen = True
        payload = deepcopy(self.ledger)
        return payload, digest(self._canonical_ledger_bytes(payload))

    def complete_outgoing_handoff(self):
        assert self.frozen
        self.frozen = False
        self.superseded = True
        self.role = "former_governor"

    def import_handoff_state(self, exported, expected_digest):
        if digest(self._canonical_ledger_bytes(exported)) != expected_digest:
            raise ValueError("handoff private_state_digest mismatch")
        self.ledger = deepcopy(exported)

    def activate_handoff(self):
        assert self.ledger is not None
        self.role = "governor"
        self.frozen = False
        self.superseded = False

    def settle_local_replica_receipt(self, receipt):
        assert self.role == "governor" and self.ledger is not None
        pair = (receipt["issuer_id"], receipt["receipt_id"])
        self.ledger["accepted"].setdefault(pair, deepcopy(receipt))

    def submit_feedback(self, caller, idempotency_key, receipt_bytes):
        receipt = json.loads(receipt_bytes)
        if receipt["issuer_id"] != caller:
            return 200, dict(status="rejected", reason_code="erasure_receipt_authority_invalid")
        pair = (receipt["issuer_id"], receipt["receipt_id"])
        if self.frozen:
            return 503, "revision_unavailable"
        if self.role != "governor":
            if self.superseded and self.ledger and pair in self.ledger["accepted"]:
                if wire(self.ledger["accepted"][pair]) == receipt_bytes:
                    return 200, dict(status="duplicate", receipt_id=receipt["receipt_id"])
                return 409, "duplicate_conflict"
            if self.superseded:
                return 409, "erasure_feedback_origin_superseded"
            return 503, "revision_unavailable"
        slot_key = (caller, idempotency_key)
        if slot_key in self.replay_slots:
            prior_bytes, prior_resp = self.replay_slots[slot_key]
            if prior_bytes != receipt_bytes:
                return 409, "duplicate_conflict"
            return 200, deepcopy(prior_resp)
        if pair in self.ledger["accepted"]:
            if wire(self.ledger["accepted"][pair]) != receipt_bytes:
                return 409, "duplicate_conflict"
            resp = dict(status="duplicate", receipt_id=receipt["receipt_id"])
            self.replay_slots[slot_key] = (receipt_bytes, resp)
            return 200, resp
        allowed_issuers = set(self.ledger["affected_peers"])
        if caller not in allowed_issuers:
            resp = dict(status="rejected", reason_code="erasure_receipt_authority_invalid")
            self.replay_slots[slot_key] = (receipt_bytes, resp)
            return 200, resp
        self.ledger["accepted"][pair] = deepcopy(receipt)
        resp = dict(status="accepted", receipt_id=receipt["receipt_id"])
        self.replay_slots[slot_key] = (receipt_bytes, resp)
        return 200, resp

    def converged(self):
        if self.role != "governor" or self.ledger is None:
            return False
        accepted = list(self.ledger["accepted"].values())
        superseded_ids = {r["supersedes_receipt_id"] for r in accepted if "supersedes_receipt_id" in r}
        winners = [r for r in accepted if r["receipt_id"] not in superseded_ids]
        by_issuer = {}
        for r in winners:
            by_issuer.setdefault(r["issuer_id"], []).append(r)
        expected = set(self.ledger["affected_peers"]) | {self.ledger["origin_at_start"]}
        if not expected.issubset(by_issuer.keys()):
            return False
        for issuer in expected:
            group = by_issuer[issuer]
            manifest = group[0]["applicable_storage_boundaries"]
            if not set(self.ledger["lower_bounds"].get(issuer, ())).issubset(manifest):
                return False
            if not manifest:
                if len(group) != 1 or group[0]["outcome"] != "no_applicable_boundaries":
                    return False
            else:
                covered = {r["scope"]["storage_boundary"] for r in group if r["outcome"] == "completed"}
                if covered != set(manifest):
                    return False
        return True


class PushIntentContracts(unittest.TestCase):
    def test_inline_registration_and_unregistration_preimages(self):
        rows = read("fixtures/push-notify-outcome-fixture.json")["registration_intents"]
        for row, action in zip(rows, ("register", "unregister"), strict=True):
            operation = f"ak.edge.push.device_registration.command.{action}.v1"
            self.assertEqual(row["operation"], operation)
            body = row["body"]
            self.assertNotIn("event", body)
            self.assertEqual(row["registration_intent_digest"], digest(wire(dict(operation=operation, body=body))))
            self.assertNotEqual(row["registration_intent_digest"], digest(wire(dict(operation_id=operation, body=body))))


class ErasureDeliveryContracts(unittest.TestCase):
    def test_hard_erasure_under_hold_preserves_bytes_and_reports_block(self):
        from tools.tests.contracts.erasure_snapshot import winning_receipts
        case = next(c for c in read("fixtures/redaction-fixture.json")["cases"]
                    if c["case_id"] == "hard_erasure_receipt")
        receipt = validator("schemas/erasure-receipt.schema.json")
        completed = case["redaction_receipt"]
        receipt.validate(completed)
        held = dict(completed, **case["hold_expectation"])
        self.assertEqual(held["outcome"], "blocked_by_legal_hold")
        self.assertEqual(held["erased_classes"], [])
        receipt.validate(held)
        self.assertFalse(receipt.is_valid({k: v for k, v in held.items() if k != "legal_hold_ref"}))
        released = dict(completed, receipt_id="ak:receipt:01970e58-0004-7000-8000-0000000004b4",
                        supersedes_receipt_id=held["receipt_id"])
        receipt.validate(released)
        for order in ([held, released], [released, held]):
            self.assertEqual(winning_receipts(order), [released])

    def test_atomic_seal_and_verified_origin_recovery(self):
        from tools.tests.contracts.erasure_snapshot import HOME, ORIGIN, signed_result, status_record
        from tools.tests.contracts.test_http_admission_and_continuation import EDGE

        primary = signed_result(status_record(), ORIGIN, ["account_private_store"])
        origin = ReceiptDelivery(ORIGIN)
        with self.assertRaises(InterruptedError):
            origin.seal(primary, peers=[HOME], crash=True)
        self.assertFalse(origin.db.execute("SELECT * FROM originals").fetchall())
        targets = [HOME, "ak:did_core:web:remote.example"]
        origin.seal(primary, peers=targets + targets)
        origin = origin.restart()
        rows = origin.pending()
        self.assertEqual(len({r[3] for r in rows}), 2)
        self.assertEqual([r[1] for r in rows], targets)
        self.assertTrue(all(r[2] == "primary_fanout" and r[4] == wire(primary) for r in rows))
        for row in rows:
            origin.settle(row, "accepted")
        self.assertFalse(origin.pending())
        origin.db.close()

        empty = EDGE["erasure_propagation"]["empty_manifest"]["receipt"]
        for verified in (ORIGIN, empty["issuer_id"]):
            site = ReceiptDelivery(empty["issuer_id"])
            site.seal(empty)
            site = site.restart()
            self.assertFalse(site.pending())
            self.assertEqual(site.db.execute("SELECT id FROM awaiting").fetchone(), (empty["receipt_id"],))
            site.resolve_origin(verified)
            site.resolve_origin(verified)
            site = site.restart()
            self.assertIsNone(site.db.execute("SELECT id FROM awaiting").fetchone())
            if verified == ORIGIN:
                row, = site.pending()
                self.assertEqual(row[:3], (empty["receipt_id"], ORIGIN, "single_hop_feedback"))
                self.assertEqual(row[4], wire(empty))
            else:
                self.assertFalse(site.pending())
            site.db.close()

    def test_delivery_faults_keep_original_and_terminal_execution(self):
        from tools.tests.contracts.erasure_snapshot import HOME, ORIGIN, signed_result, status_record
        from tools.tests.contracts.test_http_admission_and_continuation import EDGE

        successor = "ak:did_core:web:successor-origin.example"
        body = signed_result(status_record(), HOME, ["account_private_store"])
        for case in EDGE["erasure_propagation"]["delivery"]["transitions"]:
            with self.subTest(case=case):
                site = ReceiptDelivery(HOME)
                site.seal(body, origin=ORIGIN)
                site = site.restart()
                row, = site.pending()
                self.assertEqual(site.settle(row, case["result"]), case["expected"])
                site = site.restart()
                if case["expected"] == "pending_delivery":
                    replay, = site.pending()
                    self.assertEqual(replay, row)
                    if case["result"] == "signature_window_invalid":
                        def outer(request, nonce):
                            return wire([request[3], digest(request[4]), nonce, nonce + 30])
                        key = Ed25519PrivateKey.generate()
                        self.assertNotEqual(key.sign(outer(row, 1)), key.sign(outer(replay, 2)))
                    self.assertEqual(site.settle(replay, "duplicate"), "delivered")
                elif case["expected"] == "awaiting_origin_reverification":
                    self.assertFalse(site.pending())
                    site.resolve_origin(successor)
                    site = site.restart()
                    retargeted, = site.pending()
                    self.assertEqual((retargeted[0], retargeted[1], retargeted[2], retargeted[4]),
                                     (row[0], successor, "single_hop_feedback", row[4]))
                    self.assertNotEqual(retargeted[3], row[3])
                    self.assertEqual(site.settle(retargeted, "accepted"), "delivered")
                elif case["expected"].startswith("quarantined"):
                    self.assertEqual(site.settle(row, "accepted"), case["expected"])
                self.assertFalse(site.pending())
                self.assertEqual(site.db.execute("SELECT body, outcome FROM originals").fetchall(),
                                 [(wire(body), "completed")])
                site.db.close()

    def test_event_erasure_feedback_across_governance_handoff(self):
        from tools.tests.contracts.test_http_admission_and_continuation import EDGE

        handoff_cfg = EDGE["erasure_propagation"]["delivery"]["governance_handoff"]
        template = EDGE["erasure_propagation"]["empty_manifest"]["receipt"]
        g0_id = "ak:did_core:web:governor-0.example"
        g1_id = "ak:did_core:web:governor-1.example"
        g2_id = "ak:did_core:web:governor-2.example"
        replica_id = "ak:did_core:web:replica-gz.example"

        def event_receipt(issuer, number, *, boundaries=("blob_store",), outcome="completed",
                          supersedes=None, hold_ref=None):
            rec = deepcopy(template)
            rec["receipt_id"] = f"ak:receipt:01970e58-0004-7000-8000-{number:012d}"
            rec["issuer_id"] = issuer
            rec["applicable_storage_boundaries"] = list(boundaries)
            if boundaries:
                rec["outcome"] = outcome
                rec["scope"] = dict(storage_boundary=boundaries[0])
                rec["erased_classes"] = []
            else:
                rec["outcome"] = "no_applicable_boundaries"
            if supersedes is not None:
                rec["supersedes_receipt_id"] = supersedes
            if hold_ref is not None:
                rec["legal_hold_ref"] = hold_ref
            return rec

        # Scenario 1: Crash across G0 -> G1 handoff, freeze window 503, post-handoff 409 superseded,
        # re-target to G1, plus former governor G0 late hold-release H2 submitted to G1.
        g0 = EventGovernorNode(g0_id)
        g1 = EventGovernorNode(g1_id)
        g0_hold = event_receipt(g0_id, 1, outcome="blocked_by_legal_hold", hold_ref="hold-g0")
        g1_exec = event_receipt(g1_id, 2)
        r_exec = event_receipt(replica_id, 3)

        g0.start_propagation(
            t_start=400,
            affected_peers=[g0_id, g1_id, replica_id],
            lower_bounds={g0_id: ["blob_store"], g1_id: ["blob_store"], replica_id: ["blob_store"]},
            self_receipts=[g0_hold],
        )
        # G1 delivers its feedback to G0 before freeze; HTTP response is lost before G1 marks delivered.
        g1_box = ReceiptDelivery(g1_id)
        g1_box.seal(g1_exec, origin=g0_id)
        g1_row, = g1_box.pending()
        self.assertEqual(g0.submit_feedback(g1_id, g1_row[3], g1_row[4]),
                         (200, dict(status="accepted", receipt_id=g1_exec["receipt_id"])))

        # Replica seals feedback targeting G0 and crashes before sending.
        r_box = ReceiptDelivery(replica_id)
        r_box.seal(r_exec, origin=g0_id)
        r_box = r_box.restart()

        # Freeze window: both G0 (frozen) and G1 (unactivated) return 503 revision_unavailable.
        exported, state_digest = g0.freeze_for_handoff()
        r_row, = r_box.pending()
        self.assertEqual(
            g0.submit_feedback(replica_id, r_row[3], r_row[4]),
            (handoff_cfg["freeze_window_status"], handoff_cfg["freeze_window_reason"]),
        )
        self.assertEqual(
            g1.submit_feedback(replica_id, r_row[3], r_row[4]),
            (handoff_cfg["freeze_window_status"], handoff_cfg["freeze_window_reason"]),
        )
        self.assertEqual(r_box.settle(r_row, "503"), "pending_delivery")

        # Tampered private_state is rejected; valid private_state preserves original t_start.
        with self.assertRaises(ValueError):
            g1.import_handoff_state(dict(exported, t_start=999), state_digest)
        g1.import_handoff_state(exported, state_digest)
        g0.complete_outgoing_handoff()
        g1.activate_handoff()
        self.assertEqual(g1.ledger["t_start"], 400)

        # Pre-freeze accepted replay to G0 still returns duplicate; self-accession on G1 settles locally.
        self.assertEqual(g0.submit_feedback(g1_id, g1_row[3], g1_row[4]),
                         (200, dict(status="duplicate", receipt_id=g1_exec["receipt_id"])))
        g1_box.resolve_origin(g1_id)
        self.assertFalse(g1_box.pending())
        self.assertEqual(
            g1_box.db.execute("SELECT destination, state FROM deliveries ORDER BY destination").fetchall(),
            [(g0_id, "superseded_origin"), (g1_id, "settled_local")],
        )

        # Cold-restarted replica sends stale row to G0 -> 409 erasure_feedback_origin_superseded (no void archive).
        r_box = r_box.restart()
        stale_row, = r_box.pending()
        code, reason = g0.submit_feedback(replica_id, stale_row[3], stale_row[4])
        self.assertEqual((code, reason),
                         (handoff_cfg["superseded_origin_status"], handoff_cfg["superseded_origin_reason"]))
        self.assertNotIn((replica_id, r_exec["receipt_id"]), g0.ledger["accepted"])
        self.assertEqual(r_box.settle(stale_row, reason), "awaiting_origin_reverification")
        self.assertFalse(r_box.pending())

        # Replica re-verifies RealmAuthorityBundle -> G1, re-targets without re-erasure, and converges.
        r_box.resolve_origin(g1_id)
        r_box = r_box.restart()
        g1_target_row, = r_box.pending()
        self.assertEqual((g1_target_row[1], g1_target_row[4]), (g1_id, wire(r_exec)))
        code, body = g1.submit_feedback(replica_id, g1_target_row[3], g1_target_row[4])
        self.assertEqual((code, body["status"]), (200, "accepted"))
        self.assertEqual(r_box.settle(g1_target_row, body["status"]), "delivered")
        self.assertFalse(g1.converged())

        # Former governor G0 releases its legal hold after handoff and submits H2 to current governor G1.
        g0_release = event_receipt(g0_id, 4, supersedes=g0_hold["receipt_id"])
        g0_box = ReceiptDelivery(g0_id)
        g0_box.seal(g0_release, origin=g1_id)
        rel_row, = g0_box.pending()
        code, body = g1.submit_feedback(g0_id, rel_row[3], rel_row[4])
        self.assertEqual((code, body["status"]), (200, "accepted"))
        self.assertEqual(g0_box.settle(rel_row, body["status"]), "delivered")
        self.assertTrue(g1.converged())

        # Scenario 2: Chained handoff G1 -> G2 while a replica's empty proof is still pending_delivery to G0.
        g2 = EventGovernorNode(g2_id)
        exp2, dig2 = g1.freeze_for_handoff()
        g2.import_handoff_state(exp2, dig2)
        g1.complete_outgoing_handoff()
        g2.activate_handoff()
        late_peer = "ak:did_core:web:replica-late.example"
        g2.ledger["affected_peers"].append(late_peer)
        g2.ledger["lower_bounds"][late_peer] = []
        late_empty = event_receipt(late_peer, 5, boundaries=())
        late_box = ReceiptDelivery(late_peer)
        late_box.seal(late_empty, origin=g0_id)
        for old_node in (g0, g1):
            cur_row, = late_box.pending()
            self.assertEqual(old_node.submit_feedback(late_peer, cur_row[3], cur_row[4]),
                             (409, "erasure_feedback_origin_superseded"))
            self.assertEqual(late_box.settle(cur_row, "erasure_feedback_origin_superseded"),
                             "awaiting_origin_reverification")
            late_box.resolve_origin(g1_id if old_node is g0 else g2_id)
        final_row, = late_box.pending()
        self.assertEqual(final_row[1], g2_id)
        code, body = g2.submit_feedback(late_peer, final_row[3], final_row[4])
        self.assertEqual((code, body["status"]), (200, "accepted"))
        self.assertEqual(late_box.settle(final_row, body["status"]), "delivered")
        self.assertTrue(g2.converged())
        self.assertEqual(
            late_box.db.execute("SELECT COUNT(*) FROM originals").fetchone()[0], 1
        )
        for box in (g1_box, r_box, g0_box, late_box):
            box.db.close()


class RefreshContracts(unittest.TestCase):
    def setUp(self):
        fixture = read("fixtures/session-grant-issuance-fixture.json")
        self.vectors = {v["name"]: v for v in fixture["accepted_vectors"]}
        self.refresh = fixture["agent_refresh"]
        self.body = deepcopy(self.refresh["body"])
        self.auth = read("fixtures/auth-session-proof-fixture.json")
        self.results = self.auth["refresh_dispatch"]
        self.runtime = self.auth["runtime_authorization"]
        facts = dict(self.runtime["facts"])
        endpoint = facts.pop("endpoint")
        self.assertEqual(endpoint["kind"], "agent_runtime")
        self.original = RuntimeAuthorization(**facts, verification_method=endpoint["verification_method"])
        self.live = replace(self.original, certificate_expires_at="2026-08-09T00:00:00.000Z")
        self.start("agent_runtime")

    def start(self, branch):
        v = self.vectors[branch]
        self.ledger = IssuerLedger()
        self.seen = set()
        self.meta = deepcopy(v["metadata"])
        if branch == "agent_runtime":
            self.meta["scopes"] = sorted(self.meta["scopes"] + [
                "ak.self.signal.command.send.v1", "ak.self.keys.keypackages.command.consume.v1"])
        self.issuer = self.meta["issuer_id"]
        self.secret = self.ledger.issue(self.meta, "issue", {}, START, holder_current=True, authorization=self.live,
                                        random_source=lambda n: bytes.fromhex(v["random_bytes_hex"]))["session_grant"]
        self.assertEqual(self.secret, v["session_grant"])

    def rotate(self, body, now=START, secret=None, authorization=None):
        secret = secret or self.secret
        meta = self.ledger.exact_record(self.issuer, secret)[1]["metadata"]
        moment = int(timestamp(now).timestamp())
        dpop = sign_dpop(bytes(range(32, 64)), secret, "POST", URI, moment, "attempt-" + str(len(self.seen)), "nonce")
        verify_dpop(dpop, secret, meta, "POST", URI, moment, self.seen, "nonce")
        successor = dict(meta, id=meta["id"][:-2] + str(20 + self.ledger.draws),
                         not_before=now, expires_at="2026-08-08T14:00:00.000Z")
        return self.ledger.refresh(self.issuer, secret, successor, body, now, holder_current=True,
                                   runtime_public_key=KEY.public_key(), authorization=authorization or self.live,
                                   random_source=lambda n: bytes([90 + self.ledger.draws]) * n)

    def resign(self, secret):
        body = deepcopy(self.body)
        proof = body["agent_session_refresh_proof"]
        del proof["signature"]
        intent = dict(self.refresh["intent"], session_grant_digest=digest(secret.encode("ascii")),
                      agent_account_id=body["agent_account_id"],
                      agent_key_authorization_event_id=body["agent_key_authorization_event_id"])
        proof.update(issued_at=LATER, expires_at="2026-08-08T12:05:00.000Z",
                     request_canonical_digest=digest(transcript("ak.agent_session_refresh.intent.v1", intent)))
        proof["signature"] = b64u(KEY.sign(transcript(proof["context"], proof)))
        return body

    def issue_runtime(self, authorization, now, *, current=None):
        meta = deepcopy(self.meta)
        meta.update(id=meta["id"][:-2] + "42", session_chain_handle="fresh-chain", not_before=now)
        for field in ("holder_binding", "scope_details"):
            meta[field]["agent_key_authorization_event_id"] = authorization.event_id
        return self.ledger.issue(meta, "fresh", meta["holder_binding"], now, holder_current=True,
                                 authorization=current or authorization, random_source=lambda n: b"x" * n)["session_grant"]

    def test_issuer_read_before_commit(self):
        fixture = self.auth["issuer_projection"]
        self.assertEqual(self.issuer, fixture["authority"])
        self.assertEqual(self.meta["account_id"]["station_id"], fixture["home"])
        self.assertNotEqual(self.issuer, fixture["home"])
        translations = read("registry/operation-registry.json")["coordination_relations"]
        for row in fixture["dispatch"]:
            for operation in ("issue", "refresh"):
                with self.subTest(status=row["status"], operation=operation):
                    self.start("agent_runtime")
                    before = self.ledger.export()
                    status = row["status"]
                    result = None
                    try:
                        if status in {"revision_unavailable", "not_found"}:
                            relation, = [r for r in translations if r["relation"].endswith(
                                f".agent_session_{operation}_projection.v1")]
                            translation, = [t for t in relation["error_translations"]
                                            if t["downstream_http_status"] == (404 if status == "not_found" else 503)]
                            result = translation.get("entry_reason_code", translation["entry_error_code"])
                        elif status == "unknown":
                            result = "proof_invalid" if operation == "issue" else "device_unauthorized"
                        else:
                            current = self.original
                            if status == "superseded":
                                current = replace(current, event_id=self.runtime["replacement_event_id"])
                            if status in {"revoked", "generation_fenced"}:
                                current = replace(current, key_status="fenced" if status == "generation_fenced" else status)
                            now = self.original.certificate_expires_at if status == "expired" else START
                            if operation == "issue":
                                secret = self.issue_runtime(self.original, now, current=current)
                                result = "issued"
                            else:
                                secret = self.rotate(self.body, now, authorization=current)["session_grant"]
                                result = "rotated"
                            granted = self.ledger.exact_record(self.issuer, secret)[1]["metadata"]
                            self.assertEqual(granted["expires_at"], self.original.certificate_expires_at)
                    except GrantError as exc:
                        result = str(exc)
                    self.assertEqual(result, row[operation])
                    if status != "current":
                        self.assertEqual(before, self.ledger.export())
        for field in ("certificate_expires_at", "authorize_expires_at", "controller_ceiling"):
            self.start("agent_runtime")
            cut = self.original.certificate_expires_at
            current = replace(self.live, **{field: cut})
            with self.assertRaisesRegex(GrantError, "agent_key_authorization_expired"):
                self.issue_runtime(current, cut)
            with self.assertRaisesRegex(GrantError, "agent_key_authorization_expired"):
                self.rotate(self.body, cut, authorization=current)
            self.assertEqual(self.ledger.draws, 1)
        invalid = deepcopy(self.body)
        invalid["agent_session_refresh_proof"]["signature"] = b64u(bytes(64))
        with self.assertRaisesRegex(GrantError, "proof_invalid"):
            self.rotate(invalid, authorization=replace(self.live, agent_status="paused", key_status="revoked"))

    def test_runtime_admission_cuts(self):
        original = self.original
        new_event = self.runtime["replacement_event_id"]
        reasons = {row["code"]: row for row in REGISTRY["reason_codes"]}
        for cut in self.runtime["cuts"]:
            for surface in ("issue", "refresh", "consume", "signal"):
                with self.subTest(cut=cut, surface=surface):
                    self.start("agent_runtime")
                    state, now = cut["state"], cut["now"]
                    if state == "replaced":
                        facts = replace(self.live, event_id=new_event, accepted_at=now)
                    elif state in ("paused", "deactivated"):
                        facts = replace(original, agent_status=state)
                    else:
                        facts = replace(original, key_status=state)
                    before = self.ledger.export()
                    writes = RuntimeWrites(self.meta)
                    expected = cut["gate" if surface in ("issue", "refresh") else "resource"]
                    try:
                        if surface == "issue":
                            self.issue_runtime(original, now, current=facts)
                        elif surface == "refresh":
                            self.rotate(self.body, now, authorization=facts)
                        else:
                            grant = self.ledger.introspect(self.issuer, self.secret, self.meta["audience_id"],
                                                           now, authorization=facts)
                            if surface == "consume":
                                writes.consume(grant, writes.pending)
                            else:
                                writes.signal(grant)
                    except GrantError as exc:
                        code = str(exc)
                        reason = reasons[code]
                        retries = max((r["max_automatic_resubmissions"] for r in MAPPING["error_outcomes"]
                                       if r["reason_code"] == code), default=0)
                        self.assertEqual([reason["response_status"], "https://arkret.org/problems/" + reason["problem_code"],
                                          code, reason["default_recovery_class"], retries], self.runtime["denials"][expected])
                        self.assertEqual(self.ledger.export(), before)
                        self.assertEqual((writes.lookups, writes.receipts, writes.fanout, writes.sequence), (0, 0, 0, 7))
                    else:
                        self.assertEqual(expected, "allow")
                        self.assertEqual(self.ledger.draws, 1 + (surface in ("issue", "refresh")))
                        self.assertEqual(writes.receipts, int(surface == "consume"))
                        self.assertEqual(writes.fanout, int(surface == "signal"))

    def test_runtime_ceiling_and_replay(self):
        facts = self.original
        end = facts.certificate_expires_at
        for field in ("certificate_expires_at", "controller_ceiling", "authorize_expires_at"):
            limit = replace(self.live, **{field: end})
            with self.assertRaisesRegex(GrantError, "agent_key_authorization_expired"):
                self.rotate(self.body, end, authorization=limit)
        for authority in (None, replace(facts, account_id=dict(facts.account_id, station_id=self.issuer)),
                          replace(facts, verification_method="other"), replace(facts, accepted_at=end)):
            with self.assertRaisesRegex(GrantError, "device_unauthorized"):
                self.ledger.introspect(self.issuer, self.secret, self.meta["audience_id"], START, authorization=authority)
        with self.assertRaisesRegex(GrantError, "expired"):
            self.rotate(self.body, self.meta["expires_at"], authorization=self.live)
        with self.assertRaisesRegex(GrantError, "agent_key_authorization_expired"):
            self.rotate(self.body, self.meta["expires_at"], authorization=facts)
        self.rotate(self.body, START, authorization=facts)
        before = self.ledger.export()
        for body in (self.body, self.resign(self.secret)):
            with self.assertRaisesRegex(GrantError, "agent_key_authorization_expired"):
                self.rotate(body, LATER, authorization=facts)
        with self.assertRaisesRegex(GrantError, "agent_key_authorization_expired"):
            self.ledger.issue(self.meta, "issue", {}, end, holder_current=True, authorization=facts)
        self.assertEqual(before, self.ledger.export())

    def test_same_method_new_authorization(self):
        writes = RuntimeWrites(self.meta)
        original = self.original
        renewal = (self.runtime["replacement_event_id"], LATER, self.live.certificate_expires_at,
                   self.live.controller_ceiling)
        with self.assertRaisesRegex(GrantError, "device_revoked"):
            replace(original, key_status="revoked").renew_same_key(*renewal)
        current = original.renew_same_key(*renewal)
        secret = self.issue_runtime(current, LATER)
        grant = self.ledger.introspect(self.issuer, secret, self.meta["audience_id"], LATER, authorization=current)
        with self.assertRaisesRegex(GrantError, "capability_denied"):
            writes.consume(grant, writes.pending)
        self.assertEqual(writes.lookups, 0)
        changed = signed(dict(writes.pending, authorization_event_id=current.event_id), current.verification_method)
        with self.assertRaisesRegex(GrantError, "keypackage_unknown"):
            writes.consume(grant, changed)
        self.assertEqual((writes.lookups, writes.receipts), (1, 0))
        self.assertEqual(writes.claims[writes.pending["claim_id"]], original.event_id)
        fresh = signed(dict(changed, claim_id=changed["claim_id"][:-1] + "2"), current.verification_method)
        self.assertNotEqual(fresh["claim_id"], changed["claim_id"])
        writes.claims[fresh["claim_id"]] = current.event_id
        writes.consume(grant, fresh)
        writes.signal(grant)
        self.assertEqual((writes.receipts, writes.sequence, writes.fanout), (1, 8, 1))
        self.body["agent_key_authorization_event_id"] = current.event_id
        self.rotate(self.resign(secret), LATER, secret, current)

    def test_signed_refresh_replay_and_fork(self):
        intent = self.refresh["intent"]
        validator(DTO + "AgentSessionRefreshIntent").validate(intent)
        validator(DTO + "SessionGrantRefreshRequestBody").validate(self.body)
        self.assertEqual(intent["session_grant_digest"], digest(self.secret.encode("ascii")))
        proof = dict(self.body["agent_session_refresh_proof"])
        signature = strict_base64url(proof.pop("signature"), 64)
        KEY.public_key().verify(signature, transcript("ak.agent_session_refresh_proof.v1", proof))
        self.assertEqual(proof["request_canonical_digest"], digest(transcript("ak.agent_session_refresh.intent.v1", intent)))
        first = digest(transcript("ak.session_grant_refresh.request.v1", self.body))
        self.assertEqual(first, self.refresh["refresh_request_digest"])
        success = self.rotate(self.body)
        self.ledger = IssuerLedger.restore(self.ledger.export())
        self.assertEqual(self.results["new_dpop_same_body"], "replay")
        self.assertEqual(success, self.rotate(self.body, LATER))
        self.assertEqual(len(self.seen), 2)
        renewed = self.resign(self.secret)
        self.assertEqual(proof["request_canonical_digest"], renewed["agent_session_refresh_proof"]["request_canonical_digest"])
        self.assertNotEqual(first, digest(transcript("ak.session_grant_refresh.request.v1", renewed)))
        with self.assertRaisesRegex(GrantError, self.results["resigned_after_consumption"]):
            self.rotate(renewed, LATER)
        self.assertEqual(self.ledger.draws, 2)
        self.assertEqual({r["state"] for r in self.ledger.records.values()}, {"revoked"})

    def test_uncommitted_expiry_and_predecessor_binding(self):
        with self.assertRaisesRegex(GrantError, self.results["expired_uncommitted"]):
            self.rotate(self.body, LATER)
        self.assertEqual(self.ledger.draws, 1)
        successor = self.rotate(self.resign(self.secret), LATER)["session_grant"]
        snapshot = self.ledger.export()
        with self.assertRaisesRegex(GrantError, self.results["successor_with_old_proof"]):
            self.rotate(self.body, LATER, successor)
        altered = deepcopy(self.body)
        altered["agent_session_refresh_proof"]["audience_id"] = self.issuer
        with self.assertRaisesRegex(GrantError, "audience_mismatch"):
            self.rotate(altered, LATER)
        self.body["agent_account_id"]["station_id"] = self.issuer
        changed = self.resign(self.secret)
        self.assertNotEqual(changed["agent_session_refresh_proof"]["request_canonical_digest"],
                            self.body["agent_session_refresh_proof"]["request_canonical_digest"])
        with self.assertRaisesRegex(GrantError, self.results["station_changed"]):
            self.rotate(changed, LATER)
        self.assertEqual(snapshot, self.ledger.export())
        self.body = self.refresh["body"]
        self.assertEqual(self.results["successor_with_bound_proof"], "rotate")
        self.rotate(self.resign(successor), LATER, successor)
        self.assertEqual(self.ledger.draws, 3)

    def test_window_retry_requires_live_credential(self):
        for cut in self.auth["signature_recovery"]:
            self.start("issuer_a_standard")
            now = cut["now"]
            secret = self.secret
            request = dict(idempotency_key="stable", object_id="event", inner=wire(self.body))
            signatures = []
            def sign_attempt(token):
                nonce = len(signatures).to_bytes(16, "big")
                message = nonce + sha256(token.encode()).digest() + wire(dict(request, inner=digest(request["inner"])))
                signature = KEY.sign(message)
                KEY.public_key().verify(signature, message)
                signatures.append(signature)
                return deepcopy(request)

            attempts = [sign_attempt(secret)]
            if cut["cut"] == "rotated":
                prior = self.rotate({}, LATER)
                self.assertEqual(prior, self.rotate({}, now))
                secret = prior["session_grant"]
            try:
                self.ledger.introspect(self.issuer, secret, self.meta["audience_id"], now)
            except GrantError as exc:
                self.assertEqual(str(exc), "expired")
                with self.assertRaisesRegex(GrantError, "expired"):
                    self.rotate({}, now)
            else:
                attempts.append(sign_attempt(secret))
            self.assertEqual(len(set(signatures)), cut["signatures"])
            self.assertEqual(attempts, [request] * cut["signatures"])
            self.assertEqual(len(attempts) - 1, cut["accepted"])
            self.assertEqual(len(self.ledger.records), cut["records"])
            self.assertEqual(self.ledger.draws, cut["records"])
        for branch, failure in (("issuer_a_standard", "revoked"), ("recovery_candidate", "failed_precondition")):
            self.start(branch)
            if failure == "revoked":
                self.ledger.revoke(self.vectors[branch]["session_grant_ref"], caller_current=True)
            with self.assertRaisesRegex(GrantError, failure):
                self.rotate({})
            self.assertEqual(self.ledger.draws, 1)


KP = "schemas/keypackage-operations.schema.json#/$defs/"
MATERIAL = read("fixtures/keypackage-write-transcript-fixture.json")
DEVICE_FRAME = json.loads(next(c["wire_utf8"] for c in read("fixtures/websocket-binding-fixture.json")["frame_schema_cases"]
                               if c["name"] == "signal_data"))
APPLET = read("fixtures/applet-management-source-fixture.json")["governance_delivery_kats"]
PARENT, CHILD = [r["event"]["payload"]["grant"] for r in APPLET["source_rows"][:2]]
D = next(x["signed_receipt"]["recipient_durable_receipt"] for x in MATERIAL["cases"] if "signed_receipt" in x)


def endpoint(role):
    if role == "agent":
        return D["recipient_actor_id"], D["recipient_endpoint"], D["signature"]["verification_method"]
    device = DEVICE_FRAME["payload"]["sender_endpoint"]
    if role == "realm":
        return CHILD["subject"], device, "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd#" + device["device_id"]
    key = DEVICE_FRAME["delivery_authority"]["key"]
    return key["actor"], device, key["verification_method"]


def signed(obj, method, key=KEY):
    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    signature = b64u(key.sign(transcript(unsigned["domain"], unsigned)))
    return dict(unsigned, signature=dict(verification_method=method, signature=signature))


def verify(obj, key):
    unsigned = dict(obj)
    signature = strict_base64url(unsigned.pop("signature")["signature"], 64)
    key.verify(signature, transcript(obj["domain"], unsigned))


class RuntimeWrites:
    """One already verified Welcome and a durable Signal counter scoped to the same method."""

    def __init__(self, meta):
        self.lookups = self.receipts = self.fanout = 0
        self.sequence = 7
        account = meta["account_id"]
        self.pending = signed(dict(D, recipient_actor_id=dict(kind="account", account_id=account),
                                   recipient_id=account["station_id"]), meta["holder_binding"]["verification_method"])
        self.claims = {self.pending["claim_id"]: self.pending["authorization_event_id"]}

    def consume(self, grant, receipt):
        holder = grant["holder_binding"]
        if (receipt["recipient_actor_id"]["account_id"] != grant["account_id"]
                or receipt["recipient_endpoint"]["verification_method"] != holder["verification_method"]
                or receipt["authorization_event_id"] != holder["agent_key_authorization_event_id"]):
            raise GrantError("capability_denied")
        verify(receipt, KEY.public_key())
        self.lookups += 1
        if self.claims.get(receipt["claim_id"]) != receipt["authorization_event_id"]:
            raise GrantError("keypackage_unknown")
        del self.claims[receipt["claim_id"]]
        self.receipts += 1

    def signal(self, grant):
        if "ak.self.signal.command.send.v1" not in grant["scopes"]:
            raise GrantError("capability_denied")
        self.lookups += 1
        self.sequence += 1
        self.fanout += 1


class ConsumeContracts(unittest.TestCase):
    def test_private_claim_binding_and_handoff(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        cases = MATERIAL["consume_admission"]
        for role in cases["roles"]:
            actor, device, method = endpoint(role)
            request = signed(dict(D, recipient_actor_id=actor, recipient_endpoint=device,
                                  recipient_id=actor.get("account_id", {}).get("station_id", D["recipient_id"]),
                                  effective_scope=APPLET["effect_scope"]), method)
            validator(KP + "recipient_mls_durable_receipt").validate(request)
            pending = {request["claim_id"]: wire(request)}
            ledger = {}
            claim = dict(request)
            binding = {}
            writer = cases["accepted_writer"]
            station = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
            station_method = ("did:webvh:z6mkfixtureg2:g2.example#service" if role == "realm" else
                              request["recipient_id"].replace("ak:did_core:", "did:") + ":station.example#service")

            def consume(d, *, active=True, ready=True, negative=False, timely=True):
                if (d["recipient_actor_id"], d["recipient_endpoint"]) != (actor, device):
                    return "capability_denied"
                if not active:
                    return "device_unauthorized"
                try:
                    verify(d, KEY.public_key())
                except InvalidSignature:
                    return "signature_invalid"
                if not ready:
                    return "revision_unavailable"
                if any(claim[k] != d[k] for k in ("claim_id", "recipient_actor_id", "recipient_endpoint",
                                                   "authorization_event_id")):
                    return "keypackage_unknown"
                identity = digest(wire(d))
                if ledger:
                    if identity != ledger["response"]["consume_receipt"]["request_digest"]:
                        return "keypackage_already_consumed"
                    return ledger["response"]
                if negative or any(claim[k] != d[k] for k in ("claim_request_token", "keypackage_ref",
                                                              "recipient_id", "effective_scope")):
                    return "keypackage_welcome_binding_mismatch"
                if not binding:
                    return "keypackage_welcome_binding_pending"
                if not timely or any(d[k] != value for k, value in binding.items()):
                    return "keypackage_welcome_binding_mismatch"
                complete = signed(dict(domain="ak.keypackage.consume_receipt.v1", request_digest=identity,
                                       recipient_durable_receipt=d, consumed_at="2026-07-22T00:00:01.000Z"),
                                  station_method, station)
                validator(KP + "keypackage_consume_receipt").validate(complete)
                public = station.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                projection = {k: v for k, v in complete.items() if k != "recipient_durable_receipt"}
                response = dict(consume_receipt=projection, consume_signing_key=dict(
                    verification_method=station_method, public_key_base64url=b64u(public)))
                ledger.update(writer=writer, response=response)
                return response

            self.assertEqual(consume(request, active=False, ready=False), "device_unauthorized")
            self.assertEqual(consume(request, ready=False), cases["writer_inactive"])
            self.assertEqual(consume(dict(request, mls_epoch="2")), "signature_invalid")
            claim["authorization_event_id"] = DEVICE_FRAME["delivery_authority"]["key"]["authorization_ref"]
            self.assertEqual(consume(request), cases["incorrect_instance"])
            claim.update(request)
            self.assertEqual(consume(request, negative=True), cases["mismatch"])
            self.assertEqual(consume(signed(dict(request, keypackage_ref=digest(b"other")), method)), cases["mismatch"])
            self.assertEqual(consume(request), cases["pending"])
            for field in ("welcome_delivery_id", "welcome_digest", "mls_epoch"):
                binding.update({field: "other"})
                self.assertEqual(consume(request), cases["mismatch"])
                binding[field] = request[field]
            self.assertEqual(consume(request, timely=False), cases["mismatch"])
            self.assertFalse(ledger)
            first = consume(json.loads(pending[request["claim_id"]]))
            validator(KP + "keypackages_consume_response_body").validate(first)
            frozen = wire(first)
            writer = cases["replay_writer"]
            binding.clear()
            self.assertEqual(consume(signed(dict(request, mls_epoch="2"), method)), cases["fork"])
            self.assertEqual(consume(request, active=False), "device_unauthorized")
            self.assertEqual(wire(consume(request)), frozen)
            self.assertEqual(ledger["writer"], cases["accepted_writer"])
            full = dict(first["consume_receipt"], recipient_durable_receipt=request)
            self.assertEqual(full["request_digest"], digest(wire(request)))
            self.assertEqual(full["signature"]["verification_method"], first["consume_signing_key"]["verification_method"])
            verify(full, station.public_key())
            del pending[request["claim_id"]]
            self.assertFalse(pending)


SIGNALS = read("fixtures/signal-batch-results-fixture.json")
WS = "schemas/websocket-frame.schema.json#/$defs/server_frame"
STREAM = "schemas/signal-stream-frame.schema.json#/$defs/signal"


def realm_product(envelope):
    parent, child = deepcopy(PARENT), deepcopy(CHILD)
    for depth, grant in enumerate((parent, child), 1):
        grant.update(status="active", authority_depth=depth, authority_root_ref=parent["issuer_authority_refs"][0],
                     actions=["ak.message.create", "ak.message.stream.send", "ak.typing.broadcast"])
    parent["id"] = child["issuer_authority_refs"][0]["grant_id"]
    child["id"] = "ak:grant:" + "A" * 44
    applet = parent["constraints"][0]
    return dict(current_realm_head=dict(stream_ref=envelope["scope_ref"], stream_position=5,
                                        commit_id=envelope["authority_commit_id"]),
                grants=[parent, child], owner_actions=[], profile_actions=[], historical_product_policies=[],
                current_matches_historical=True, applet=dict(applet_id=applet["applet_id"],
                service_id=parent["subject"]["service_id"], registration_epoch=applet["registration_epoch"],
                historical_management_policies=[]))


def signal_header(envelope):
    header = {k: v for k, v in envelope.items() if k not in {"proof", "encrypted_payload"}}
    header.update({k: v for k, v in envelope["encrypted_payload"].items() if k != "ciphertext"})
    return wire(header)


def signal_cipher(domain):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from tools.generators.lib.content_history import expand
    root = expand(bytes(range(32)), "ak.signal.root.v1", b"", 32)
    scope = APPLET["effect_scope"]["realm_id"].encode()
    exported = expand(root, "exported", sha256(scope).digest(), 32)
    return AESGCM(expand(exported, "ak.signal.key.v1", domain, 16))


def leaf(frame):
    key = frame["delivery_authority"]["key"]
    return dict(actor_id=key["actor"], endpoint=frame["payload"]["sender_endpoint"],
                authorization_event_id=key["authorization_ref"], signature_key_base64url=key["public_key_base64url"])


def make_frame(role):
    from tools.generators.lib.signal_endpoint import sender_domain
    frame = deepcopy(DEVICE_FRAME)
    env = frame["payload"]
    actor, device, method = endpoint(role)
    env.update(sender_actor_id=actor, sender_endpoint=device, scope_ref=APPLET["effect_scope"],
               sent_at="2026-09-21T00:00:00.000Z", expires_at="2026-09-21T00:02:00.000Z")
    frame["delivery_authority"]["key"].update(actor=actor, verification_method=method)
    if role == "realm":
        frame["delivery_authority"]["product_authority"] = realm_product(env)
    payload = dict(kind="ak.typing", payload_sequence="7", typing=True, ttl_ms=8000,
                   target_ref=dict(kind="strand", strand_id="ak:strand:" + "A"*44))
    cipher = signal_cipher(sender_domain(leaf(frame)))
    env["encrypted_payload"]["ciphertext"] = b64u(cipher.encrypt(bytes(12), wire(payload), signal_header(env)))
    del env["proof"]
    binding = dict(context="ak.signal_proof.v1", verification_method=method, created_at=env["sent_at"],
                   sender_actor_id=actor, sender_endpoint=device, envelope_digest=digest(wire(env)))
    env["proof"] = dict(verification_method=method, signature=b64u(KEY.sign(transcript(binding["context"], binding))))
    return frame


def product_allowed(product, actor, required):
    if not product or "applet" not in product or len(wire(product)) > 32768:
        return False
    installation = product["applet"]
    for cut in ("historical", "current"):
        same = cut == "historical" or product.get("current_matches_historical")
        grants = product["grants"] if same else product["current_grants"]
        management = installation[("historical" if same else cut) + "_management_policies"]
        policies = product[("historical" if same else cut) + "_product_policies"]
        if len(grants) != 2 or any(p["effect"] == "deny" for p in management + policies):
            return False
        parent, child = grants
        if (child["subject"] != actor or parent["subject"] != child["issuer_actor_id"]
                or parent["subject"]["service_id"] != installation["service_id"]
                or child["issuer_authority_refs"] != [dict(kind="grant", grant_id=parent["id"])]):
            return False
        for grant in grants:
            constraint = grant["constraints"][0]
            if (grant["status"] != "active" or not required.issubset(grant["actions"])
                    or grant["realm_id"] != actor["realm_actor_id"]["realm_id"]
                    or constraint["executed_by"] != grant["subject"]
                    or any(constraint[k] != installation[k] for k in ("applet_id", "registration_epoch"))):
                return False
    return True


class DeliveryContracts(unittest.TestCase):
    def test_signed_delivery_and_leaf_equality(self):
        from tools.generators.lib.content_history import unb64
        from tools.generators.lib.signal_endpoint import verified_sender_domain

        for role in SIGNALS["delivery_checks"]["roles"]:
            frame = make_frame(role)
            env, authority = frame["payload"], frame["delivery_authority"]
            validator("schemas/signal-envelope.schema.json#").validate(env)
            validator(WS).validate(frame)
            line = dict(kind="signal", envelope=env, delivery_authority=authority)
            validator(STREAM).validate(line)
            self.assertIsNone(websocket_signal_fixture_digest_error(frame))
            extra = dict(authority, recipient_account_id=endpoint("human")[0]["account_id"])
            self.assertFalse(validator(STREAM).is_valid(dict(line, delivery_authority=extra)))
            self.assertFalse(validator(WS).is_valid(dict(frame, delivery_authority=extra)))
            accepted = deepcopy(leaf(frame))
            domain = verified_sender_domain(leaf(frame), accepted)
            encrypted = env["encrypted_payload"]
            plaintext = signal_cipher(domain).decrypt(unb64(encrypted["nonce"]), unb64(encrypted["ciphertext"]),
                                                      signal_header(env))
            validator("schemas/signal-typing.schema.json#").validate(json.loads(plaintext))
            for field in ("authorization_ref", "public_key_base64url", "verification_method", "actor"):
                wrong = deepcopy(frame)
                key = wrong["delivery_authority"]["key"]
                if field == "authorization_ref":
                    key[field] = D["authorization_event_id"]
                    with self.assertRaises(ValueError):
                        verified_sender_domain(leaf(wrong), accepted)
                else:
                    key[field] = endpoint("agent" if role != "agent" else "human")[0] if field == "actor" else "invalid"
                    self.assertIsNotNone(websocket_signal_fixture_digest_error(wrong))
            if role == "realm":
                from tools.generators.lib.content_history import did_key
                bare = did_key(unb64(authority["key"]["public_key_base64url"]), b"\xed\x01").split("#")[0]
                self.assertEqual(env["proof"]["verification_method"], bare + "#" + env["sender_endpoint"]["device_id"])
                self.assertEqual(env["scope_ref"]["realm_id"], env["sender_actor_id"]["realm_actor_id"]["realm_id"])
                for actor in (PARENT["issuer_actor_id"], PARENT["subject"], {"kind": "ghost"}):
                    changed = dict(env, sender_actor_id=actor)
                    self.assertIsNotNone(websocket_signal_fixture_digest_error(dict(frame, payload=changed)))
                for device in (endpoint("agent")[1], dict(env["sender_endpoint"], device_id="other")):
                    self.assertIsNotNone(websocket_signal_fixture_digest_error(
                        dict(frame, payload=dict(env, sender_endpoint=device))))
                self.assertFalse(validator(STREAM).is_valid(dict(line, envelope=dict(env, sender_endpoint=endpoint("agent")[1]))))
                self.assertFalse(validator(STREAM).is_valid(dict(line, delivery_authority=dict(
                    authority, product_authority=dict(authority["product_authority"], current_scope_head={})))))

    def test_managed_delivery_requires_both_authority_cuts(self):
        frame = make_frame("realm")
        actor = frame["payload"]["sender_actor_id"]
        product = frame["delivery_authority"]["product_authority"]
        for required in ({"ak.typing.broadcast"}, {"ak.message.stream.send", "ak.message.create"}):
            self.assertTrue(product_allowed(product, actor, required))
            for failure in SIGNALS["delivery_checks"]["realm_failures"]:
                changed = deepcopy(product)
                if failure == "grant_gap":
                    changed["grants"].pop()
                if failure == "missing_applet":
                    del changed["applet"]
                if failure == "management_denial":
                    changed["applet"]["historical_management_policies"] = [dict(effect="deny")]
                if failure == "inactive_installation":
                    changed["applet"]["registration_epoch"] = digest(b"reinstalled")
                if failure in {"current_denial", "historical_denial"}:
                    changed.update(current_matches_historical=False, current_grants=deepcopy(changed["grants"]),
                                   current_product_policies=[])
                    changed["applet"]["current_management_policies"] = []
                    changed["current_grants" if failure == "current_denial" else "grants"][1]["actions"] = []
                gates = dict(source="G", head_fresh=True, handoff_complete=True, fenced=False, generation=2,
                             revision=5, leaves=1)
                gates.update({"wrong_governor": dict(source="other"), "stale_head": dict(head_fresh=False),
                              "incomplete_handoff": dict(handoff_complete=False), "fenced": dict(fenced=True),
                              "old_generation": dict(generation=1), "revision_gap": dict(revision=6),
                              "removed_leaf": dict(leaves=0)}.get(failure, {}))
                self.assertFalse(gates["source"] == "G" and gates["head_fresh"] and gates["handoff_complete"]
                                 and not gates["fenced"] and gates["generation"] == 2 and gates["revision"] <= 5
                                 and gates["leaves"] == 1 and product_allowed(changed, actor, required), failure)
