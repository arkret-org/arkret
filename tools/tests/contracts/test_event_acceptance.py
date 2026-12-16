"""Event acceptance at the verified authority boundary.

The oracle observes atomic acceptance, state write targets and transition values.
It does not infer authority from a producer key, or emulate every domain reducer.
"""
from functools import cache
import copy
import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_event_kind_vector_gaps import collect_event_evidence
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.transcript import canonical
from tools.pipeline.event_admission_contract import selected_branches
from tools.tests.contracts.test_security_event_vectors import verify_event
from tools.tests.contracts.test_transcript_descriptors import ART, document


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


@cache
def validator():
    schemas = [document(p) for p in (ART / "schemas").glob("*.json")]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    return Draft202012Validator(document("schemas/event-envelope.schema.json"), registry=registry)


def admission(row, event):
    if row["wire_scope"] == "actor_private_event":
        return "actor_private_event"
    matches = [name for name, guard in selected_branches(row)
               if validator().evolve(schema=guard).is_valid(event)]
    if len(matches) != 1 or matches[0] == "deny":
        raise ValueError("no unique admission")
    return matches[0]


def lookup(event, path, item=None):
    value = {"payload": event["payload"], "envelope": event, "item": item,
             "event_id": event["event_id"]}
    for key in path.split("."):
        value = value[key]
    return value


def applicable(event, condition, pre):
    if not condition:
        return True
    op = condition["kind"]
    try:
        value = lookup(event, condition["field"])
    except KeyError:
        return op == "field_absent"
    if op == "matches_default_strand":
        return value == pre.get("default_strand")
    if op == "field_equals":
        return canonical(value) == canonical(condition["const"])
    if op in ("field_present", "field_absent"):
        return op == "field_present"
    raise ValueError("unknown condition")


def selector_inputs(event, selector, item):
    # Observe ordered source components, not a synthetic serialized storage key.
    if not selector:
        return []
    parts = []
    for part in selector.get("components", [selector]):
        if isinstance(part, str):
            parts.append(lookup(event, part, item))
        elif part["kind"] == "literal":
            parts.append(part["value"])
        elif "field" in part:
            parts.append(lookup(event, part["field"], item))
        else:
            namespace = part["kind"].split(":")[1]
            parts.append(event["event_id"].replace("ak:event:", f"ak:{namespace}:"))
    return parts


def resolve(event, expr):
    return expr["const"] if "const" in expr else lookup(event, expr["field"])


def instances(event, write, pre):
    each = write.get("for_each")
    if not each:
        return [None]
    if "field" in each:
        return event["payload"].get(each["field"].removeprefix("payload."), [])
    if each["source"] != "active_strand_positions":
        raise ValueError("unknown source")
    positions = sorted(pre["positions"], key=lambda x: (x["rank"], x["strand_id"]))
    if (len(positions) != lookup(event, each["count_field"])
            or digest(positions) != lookup(event, each["snapshot_field"])):
        raise ValueError("stale snapshot")
    return positions


def reduce_effects(event, row, private, pre):
    payload = event["payload"]
    owner = row["effect_ownership"]["kind"]
    result = {"accepted_event_id": event["event_id"], "owner": owner, "writes": []}
    if owner == "private_service_effect":
        if event["kind"] in private:
            contract = private[event["kind"]]
            rule = contract["concurrency"]["kind"]
            parts = [lookup(event, path.removeprefix("canonical_json(").removesuffix(")"))
                     for path in contract["unique_key"]["components"]]
            effect = dict(family=contract["state_family"], inputs=parts, operation=rule)
            if rule == "server_revision_cas":
                if pre["revision"] != payload["expected_server_revision"]:
                    raise ValueError("revision")
                revision = pre["revision"]
                effect["revision"] = str(int(revision) + 1) if isinstance(revision, str) else revision + 1
            elif rule == "causal_then_hlc_then_device":
                if pre["readable_position"] != payload["position"]:
                    raise ValueError("position")
                effect["winner"] = payload["position"]  # initially absent marker
            elif rule == "target_state_cas":
                if pre["pending_request"] != payload["request_id"]:
                    raise ValueError("request")
                effect["rejected"] = payload["request_id"]
            elif rule == "create_once_digest":
                if pre["existing_request"] is not None:
                    raise ValueError("request")
                effect["request"] = payload["request_canonical_digest"]
            else:
                raise ValueError("unknown private merge")
        elif event["kind"].startswith("ak.contact."):
            if (pre["version"] + 1 != payload["version"]
                    or pre["previous"] != payload.get("predecessor_event_id")):
                raise ValueError("lineage")
            effect = dict(family="contact", operation=event["kind"], version=payload["version"],
                          inputs=[event["actor_id"], payload["peer"], payload["trust_domain_id"]])
        else:
            raise ValueError("unknown service")
        result["writes"].append(effect)
    elif owner == "authority_commit_effect":
        if str(pre["generation"]) != payload["expected_governance_generation"]:
            raise ValueError("generation")
        result["authority"] = dict(generation=pre["generation"] + 1,
                                   station=payload["new_governance_station_id"])
    elif owner == "typed_state_writer":
        for write in row["state_writes"]:
            if not applicable(event, write.get("condition"), pre):
                continue
            family = write["state_family"]
            projection = write["state_projection"]
            for item in instances(event, write, pre):
                parts = selector_inputs(event, write["state_selector"], item)
                effect = dict(family=family, inputs=parts, operation=projection["kind"])
                if projection["kind"] == "transition":
                    if pre["current"][family] != resolve(event, projection["from"]):
                        raise ValueError("predecessor")
                    effect["next"] = resolve(event, projection["to"])
                elif "value" in projection:
                    effect["value_digest"] = digest(resolve(event, projection["value"]))
                elif "value_projection" in projection:
                    members = projection["value_projection"].get("members", [])
                    constants = {m["name"]: m["literal"] for m in members if "literal" in m}
                    if constants:
                        effect["constants"] = constants
                elif projection["kind"] == "apply_patch" and "patch" in payload:
                    for path in payload["patch"]:
                        if path.split(".")[0] not in projection["allowed_paths"]:
                            raise ValueError("patch path")
                    effect["patch_digest"] = digest(payload["patch"])
                result["writes"].append(effect)
        if not result["writes"]:
            raise ValueError("missing write")
    elif owner != "durable_fact_no_current_projection":
        raise ValueError("unknown ownership")
    return result


def check_bindings(event):
    kind = event["kind"]
    payload = event["payload"]
    actor = event["actor_id"]
    realm = event["scope_ref"].get("realm_id")
    if kind == "ak.agent.provision":
        if actor["account_id"]["principal_id"] != payload["controller_principal_id"]:
            raise ValueError("controller")
    if kind == "ak.agent.action_request" and actor["account_id"]["principal_id"] != payload["agent_id"]:
        raise ValueError("request author")
    if kind == "ak.sidecar.audience.confirm":
        if actor["account_id"] != payload["participant_authority"]["controller_account_id"]:
            raise ValueError("controller")
    if kind == "ak.audit.erasure_receipt" and actor.get("service_id") != payload["issuer_id"]:
        raise ValueError("issuer")
    if kind in ("ak.contact.accepted", "ak.contact.rejected"):
        if payload["peer"].get("account_id") == actor["account_id"]:
            raise ValueError("self contact")
    for source in {
        "ak.audit.erasure_receipt": ["scope"], "ak.mimi.room_binding": ["binding_scope"],
        "ak.sidecar.audience.confirm": ["participant_authority"], "ak.space.create": ["object"],
        "ak.capability.grant": ["grant"], "ak.agent.action_approve": ["target"],
    }.get(kind, []):
        if payload[source]["realm_id"] != realm:
            raise ValueError("realm binding")


def authorized_method(grant):
    if "agent_verification_method" in grant:
        method = grant["agent_verification_method"]
        principal = grant["actor"]["account_id"]["principal_id"]
        if ("verification_method" in grant or not principal.startswith("ak:did_core:key:")
                or not method.startswith(principal.replace("ak:did_core:", "did:") + "#")):
            raise ValueError("runtime signer")
        return method
    return grant["verification_method"]


def submit(event, row, private, pre, journal):
    grant = pre["verified_authority"]
    if (event["producer_proof"]["verification_method"] != authorized_method(grant)
            or event["actor_id"] != grant["actor"]):
        raise ValueError("signer")
    verify_event(event, Ed25519PublicKey.from_public_bytes(bytes.fromhex(grant["public_key_hex"])))
    identity = event["event_id"]
    if identity in journal:
        return "exact_retry", journal[identity]
    if (grant["kind"] != event["kind"] or row["event_kind"] != event["kind"]
            or grant["scope"] != event["scope_ref"] or grant["branch"] != admission(row, event)):
        raise ValueError("authority")
    if pre["confirmed_event_id"] != identity:
        raise ValueError("confirmation")
    for field, value in pre["commits"].items():
        if event["payload"][field] != value:
            raise ValueError("commit")
    check_bindings(event)
    state = reduce_effects(event, row, private, pre)
    journal[identity] = state
    return "accept", state


class EventAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry = document("registry/event-kind-registry.json")
        cls.private = registry["actor_private_contracts"]["event_writes"]
        cls.rows = {r["event_kind"]: r for r in registry["event_kinds"] if r["status"] == "active"}
        cls.cases = document("fixtures/event-acceptance-fixture.json")["event_cases"]

    def test_exact_partition(self):
        roots = document("fixtures/crypto-signature-fixture.json")["event_cases"]
        kinds = [r["input"]["kind"] for r in self.cases] + [r["event_kind"] for r in roots]
        self.assertCountEqual(kinds, list(self.rows))
        self.assertEqual(len({r["name"] for r in self.cases}), len(self.cases))
        for kind, info in collect_event_evidence(ART).items():
            self.assertEqual(info["tiers"], {"shape_only", "cryptographic_proof",
                                            "admission_and_state"}, kind)

    def test_cross_object_bindings(self):
        events = {case["input"]["kind"]: case["input"] for case in self.cases}
        for kind in ("ak.audit.erasure_receipt", "ak.mimi.room_binding", "ak.sidecar.audience.confirm",
                     "ak.space.create", "ak.capability.grant", "ak.agent.action_approve"):
            event = copy.deepcopy(events[kind])
            event["scope_ref"]["realm_id"] = "different"
            with self.assertRaisesRegex(ValueError, "realm binding"):
                check_bindings(event)
        for kind in ("ak.agent.provision", "ak.sidecar.audience.confirm", "ak.agent.action_request"):
            event = copy.deepcopy(events[kind])
            event["actor_id"]["account_id"]["principal_id"] = "different"
            with self.assertRaisesRegex(ValueError, "controller|request author"):
                check_bindings(event)
        normal = document("fixtures/contact-round-kat.json")["cases"][0]
        for kind in ("ak.contact.accepted", "ak.contact.rejected"):
            event = events[kind]
            request = normal["contact_round"]
            self.assertEqual(event["actor_id"], request["sorted_pair_member_ids"][1])
            self.assertEqual(event["payload"]["peer"]["account_id"],
                             request["sorted_pair_member_ids"][0]["account_id"])
            for field in ("request_event_id", "request_acceptance_receipt_digest"):
                self.assertEqual(event["payload"][field], request[field])
        self.assertEqual(events["ak.contact.accepted"]["payload"]["contact_round_id"],
                         normal["expected_contact_round_id"])

    def test_atomic_admission_and_replay(self):
        for case in self.cases:
            body = case["input"]
            with self.subTest(kind=body["kind"]):
                pre = case["prestate"]
                grant = pre["verified_authority"]
                self.assertEqual(case["public_key_hex"], grant["public_key_hex"])
                proof = dict(verification_method=authorized_method(grant), created_at=body["created_at"],
                             jws=case["expected_signature"])
                event = body
                self.assertEqual(event["producer_proof"], proof)
                self.assertEqual(event["event_id"], case["expected_event_id"])
                validator().validate(event)
                row = self.rows[body["kind"]]
                journal = {}

                def run(context, candidate=event):
                    return submit(candidate, row, self.private, context, journal)

                observed = []
                for attempt in range(2):
                    decision, state = run(pre)
                    observed.append(decision)
                    self.assertEqual(state, case["expected_state"])
                    self.assertEqual(journal, {event["event_id"]: case["expected_state"]})
                header, sig = proof["jws"].split("..")
                raw = unb64(sig)
                bad = dict(proof, jws=header + ".." + b64(bytes([raw[0] ^ 1]) + raw[1:]))
                with self.assertRaises(InvalidSignature):
                    run(pre, dict(event, producer_proof=bad))
                observed.append("reject_signature")
                self.assertEqual(journal, {event["event_id"]: case["expected_state"]})
                journal.clear()
                with self.assertRaises(InvalidSignature):
                    run(pre, dict(event, producer_proof=bad))
                with self.assertRaisesRegex(ValueError, "identity"):
                    run(pre, dict(event, created_at="2000-01-01T00:00:00.000Z"))
                for field in ("scope", "branch", "kind"):
                    with self.assertRaisesRegex(ValueError, "authority"):
                        run(dict(pre, verified_authority=dict(grant, **{field: None})))
                observed.append("reject_authority")
                with self.assertRaisesRegex(ValueError, "confirmation"):
                    run(dict(pre, confirmed_event_id=None))
                observed.append("reject_unconfirmed")
                self.assertEqual(observed, case["expected_effects"])
                for key, reason in (("commits", "commit"), ("current", "predecessor")):
                    for name in pre.get(key, {}):
                        stale = copy.deepcopy(pre)
                        stale[key][name] = "different"
                        with self.assertRaisesRegex(ValueError, reason):
                            run(stale)
                for key, reason in (("positions", "snapshot"), ("revision", "revision"),
                                    ("generation", "generation"), ("version", "lineage"),
                                    ("pending_request", "request"), ("existing_request", "request"),
                                    ("readable_position", "position")):
                    if key in pre:
                        stale = dict(pre, **{key: [] if key == "positions" else -1})
                        with self.assertRaisesRegex(ValueError, reason):
                            run(stale)
                self.assertFalse(journal)
