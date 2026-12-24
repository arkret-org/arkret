"""Event acceptance at the verified authority boundary.

The oracle observes atomic acceptance, state write targets and transition values.
It does not infer authority from a producer key, or emulate every domain reducer.
"""
from functools import cache
import copy
import hashlib
import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.event_authority import authorize, snapshots
from tools.tests.contracts.authority_mutations import mutations
from tools.checks.check_event_kind_vector_gaps import collect_event_evidence
from tools.generators.lib.content_history import b64, unb64
from tools.generators.lib.transcript import canonical
from tools.pipeline.event_admission_contract import selected_branches
from tools.tests.contracts.test_security_event_vectors import verify_event
from tools.tests.contracts.test_transcript_descriptors import ART, document


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


@cache
def validator(name="event-envelope"):
    schemas = [document(p) for p in (ART / "schemas").glob("*.json")]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    return Draft202012Validator(document("schemas/" + name + ".schema.json"), registry=registry)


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
    if op == "targets_strand":
        return value.startswith("ak:strand:")
    if op == "targets_existing_calendar_source":
        return value.startswith("ak:strand:") and value in pre.get("calendar_sources", {})
    if op == "targets_current_relation":
        edge = pre.get("target_relation", {})
        return (value.startswith("ak:relation:") and edge.get("relation_id") == value
                and edge.get("state") == "active")
    if op == "matches_default_strand":
        return value == pre.get("default_strand")
    if op == "field_equals":
        return canonical(value) == canonical(condition["const"])
    if op in ("field_present", "field_absent"):
        return op == "field_present"
    raise ValueError("unknown condition")


def selector_inputs(event, selector, item, pre):
    # Observe ordered source components, not a synthetic serialized storage key.
    if not selector:
        return []
    parts = []
    for part in selector.get("components", [selector]):
        if isinstance(part, str):
            parts.append(lookup(event, part, item))
        elif part.get("field") == "current.target_relation.primary_conflict_domain":
            parts.append(pre["target_relation"]["primary_conflict_domain"])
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
    if each["source"] == "active_agent_authorizations":
        if lookup(event, each["guard"]) != pre["control_commit_id"]:
            raise ValueError("stale control revision")
        active = pre["active_agent_authorizations"]
        if len(active) > each["max_items"]:
            raise ValueError("authorization set exceeds bound")
        return sorted(active, key=lambda x: (x["key_id"], x["authorized_event_id"]))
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
            elif rule == "position_then_hlc_then_device_then_event":
                if pre["readable_position"] != payload["position"]:
                    raise ValueError("position")
                effect["winner_sequence"] = "1"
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
            if (pre["revision"] + 1 != payload["revision"]
                    or pre["previous"] != payload.get("predecessor_event_id")):
                raise ValueError("lineage")
            effect = dict(family="contact", operation=event["kind"], revision=payload["revision"],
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
                parts = selector_inputs(event, write["state_selector"], item, pre)
                effect = dict(family=family, inputs=parts, operation=projection["kind"])
                if projection["kind"] == "transition":
                    if pre["current"][family] != resolve(event, projection["from"]):
                        raise ValueError("predecessor")
                    effect["next"] = resolve(event, projection["to"])
                elif family == "realm_actor_state":
                    effect["value_digest"] = digest(payload)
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
    if kind == "ak.audit.erasure_receipt" and actor.get("service_id") != payload["issuer_id"]:
        raise ValueError("issuer")
    if kind in ("ak.contact.accepted", "ak.contact.rejected"):
        if payload["peer"].get("account_id") == actor["account_id"]:
            raise ValueError("self contact")
    for source in {
        "ak.audit.erasure_receipt": ["scope"], "ak.mimi.room_binding": ["binding_scope"],
        "ak.space.create": ["object"],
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


def verify_account_endpoint(event, cut):
    """Resolve the account-data case through the actual signed two-certificate path."""
    from datetime import datetime
    from tools.tests.contracts.test_endpoint_auth import message, public, verify_path

    kats = document("fixtures/crypto-signature-fixture.json")["transcript_kats"]
    anchor = copy.deepcopy(kats["ak.endpoint_auth.account_generation_cert.v1"]["carrier"])
    cap = kats["ak.endpoint_auth.endpoint_capability_cert.v1"]["carrier"]
    root = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cut["root_key"]))
    signature, = anchor["authority_proof"].pop("signatures")
    root.verify(unb64(signature), message("account_generation_cert", anchor))
    method, = anchor["authority_proof"]["signer_kids"]
    del anchor["authority_proof"]
    pop = anchor.pop("anchor_device_pop_signature")
    public(anchor["anchor_signing_key"]).verify(unb64(pop), message("generation_anchor_pop", anchor))
    key = verify_path(anchor, [cap], datetime.fromisoformat(cut["committed_at"]), cut["revoked_devices"])
    endpoint = cap["endpoint_subject"]
    if (anchor["account_id"] != event["actor_id"]["account_id"]
            or anchor["device_generation"] != cut["current_generation"]
            or endpoint["kind"] != "human_device" or unb64(key).hex() != cut["key"]["key_hex"]
            or method.split("#")[0] + "#" + endpoint["device_id"] != event["producer_proof"]["verification_method"]):
        raise ValueError("endpoint binding")


def submit(event, row, private, pre, journal, cut):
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
    authorize(event, grant["public_key_hex"], admission(row, event), cut)
    if event["kind"] == "ak.account_data.set":
        verify_account_endpoint(event, cut)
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

    def test_agent_lifecycle_kind_and_prestate(self):
        from tools.checks.event_authority import check_domain
        fixture = document("fixtures/agent-vectors-fixture.json")
        cases = next(c for c in fixture["cases"] if c["name"] == "agent_controller_lifecycle")
        events = {c["input"]["kind"]: c for c in self.cases}
        covered = set()
        for vector in cases["transition_cases"]:
            kind, current = vector["kind"], vector["current"]
            event = dict(events[kind]["input"], payload=vector["payload"])
            covered.add((kind, current, event["payload"].get("expected_status")))
            validator().validate(event)
            cut = dict(snapshots()[kind], agent_status=current)
            if vector["accepted"]:
                check_domain(event, cut)
            else:
                with self.assertRaises(ValueError):
                    check_domain(event, cut)
            for key in ["transition"] + ([] if kind.endswith("deactivate") else ["expected_status"]):
                bad = dict(event, payload=dict(event["payload"], **{key: "active"}))
                self.assertFalse(validator().is_valid(bad))
        self.assertEqual(len(covered), 12)
        for source, target in [("pause", "resume"), ("resume", "pause")]:
            case = events["ak.agent." + source]
            event = dict(case["input"], kind="ak.agent." + target)
            original_approval_target = event["event_id"]
            body = {k: v for k, v in event.items() if k not in {"event_id", "producer_proof", "unsigned"}}
            event["event_id"] = "ak:event:" + b64(b"\x01" + hashlib.sha256(canonical(body)).digest())
            self.assertNotEqual(original_approval_target, event["event_id"])
            with self.assertRaises(InvalidSignature):
                verify_event(event, Ed25519PublicKey.from_public_bytes(bytes.fromhex(case["public_key_hex"])))

    def test_agent_settlement_disclosure_and_revision(self):
        event = next(c["input"] for c in self.cases if c["case_id"] == "agent_pause")
        def valid(schema, name, value):
            return validator(schema).evolve(schema={"$ref": "#/$defs/" + name}).is_valid(value)

        closed = {"decision": "closed_expired", "request_event_id": event["event_id"],
                  "committed_at": event["created_at"]}
        selector = {"kind": "agent_action_request_decision", "controller_actor_id": event["executed_by"],
                    "request_event_id": event["event_id"], "realm_id": event["scope_ref"]["realm_id"]}
        current = {"selector": selector, "value": closed}
        self.assertTrue(valid("current-state", "current_agent_action_request_decision", current))
        self.assertFalse(valid("current-state", "current_agent_action_request_decision",
                               dict(current, revision={})))
        commit_id = "ak:stream_commit:" + event["event_id"].split(":")[-1]
        for key, value in (("commit_id", commit_id), ("approve_event_id", event["event_id"])):
            self.assertFalse(valid("agent-operations", "agent_action_request_decision", dict(closed, **{key: value})))
        approved = dict(closed, decision="approved", approve_event_id=event["event_id"], commit_id=commit_id)
        self.assertFalse(valid("current-state", "current_agent_action_request_decision", dict(current, value=approved)))
        self.assertTrue(valid("current-state", "current_agent_action_request_decision",
                              dict(current, value=approved, revision={"commit_id": commit_id, "stream_position": 1})))
        lookup = {"agent_id": event["actor_id"]["account_id"]["principal_id"], "request_id": "pending"}
        self.assertTrue(valid("agent-operations", "self_agent_action_request_settle_request_body", lookup))
        self.assertFalse(valid("agent-operations", "peer_agent_action_request_settle_request_body", lookup))

    def test_signed_domain_transitions(self):
        from tools.checks import check_release_blocking_event_behavior as domain

        events = {case["input"]["kind"]: case["input"] for case in self.cases}
        fixtures = document("fixtures/release-blocking-event-behavior-fixture.json")["cases"]
        reducers = {
            "ak.audit.erasure_receipt": domain.erasure_receipt,
            "ak.realm.settings.update": domain.realm_settings_update,
            "ak.strand.stage.set": domain.strand_stage_set,
            "ak.strand.watch.set": domain.strand_watch_set,
        }
        for kind, vectors in fixtures.items():
            with self.subTest(kind=kind):
                if kind in ("preview_policy", "plaintext_visible_services"):
                    continue  # Field semantics are exercised separately against their closed member schemas.
                event = events[kind]
                payload = event["payload"]
                case = next(v for v in vectors if v["expected"]["decision"] == "accept" and v["payload"] == payload)
                pre, checks = case["pre_state"], case["input"].copy()
                self.assertEqual(event["scope_ref"], dict(kind="realm", realm_id=pre["realm_id"]))
                self.assertEqual(event["actor_id"], pre.get("actor_id") or dict(kind="service", service_id=pre["signer_id"]))
                expected = case["expected"]
                if "event_id" in checks:
                    expected = json.loads(json.dumps(expected).replace(checks["event_id"], event["event_id"]))
                    checks["event_id"] = event["event_id"]
                if "event_created_at" in checks:
                    self.assertEqual(event["created_at"], checks["event_created_at"])
                if kind.startswith("ak.moderation."):
                    result = domain.moderation(kind, pre, payload, checks)
                else:
                    result = reducers[kind](pre, payload, checks)
                self.assertEqual(result, expected)

        from tools.artifact_lint.proof_context_schemas import validate_owner_transfer_reference

        transfer = document("fixtures/detached-object-signature-kat-fixture.json")["owner_transfer"]
        self.assertEqual(events["ak.realm.owner.transfer"], transfer["event"])
        validate_owner_transfer_reference(transfer)
        payload = events["ak.schema.define"]["payload"]
        schema_id = payload["value"]["$id"]
        checks = dict(requested_schema_id=schema_id, instance={})
        self.assertEqual(domain.schema_definition({}, payload, checks),
                         domain.accepted(selected_schema_id=schema_id, instance_valid=True))
        prior = dict(accepted_definitions={schema_id: payload["value"]})
        self.assertEqual(domain.schema_definition(prior, payload, checks)["decision"], "reject")

    def test_authority_boundaries(self):
        events = {case["input"]["kind"]: case for case in self.cases}

        def check(kind, **changes):
            case = events[kind]
            authorize(case["input"], case["public_key_hex"], case["prestate"]["verified_authority"]["branch"],
                      dict(snapshots()[kind], **changes))

        kind = "ak.realm.actor.create"
        grant, = snapshots()[kind]["grants"]
        parts = [dict(grant, constraints={k: v for k, v in grant["constraints"].items() if k != field})
                 for field in grant["constraints"]]
        self.assertGreater(len(parts), 1)
        with self.assertRaisesRegex(ValueError, "no applicable grant"):
            check(kind, grants=parts)
        check(kind, grants=parts + [grant])
        kind = "ak.realm_invite_link.accept"
        with self.assertRaises(InvalidSignature):
            check(kind, link=dict(snapshots()[kind]["link"], public_key=b64(bytes(32))))
        kind = "ak.account_data.set"
        event, cut = events[kind]["input"], snapshots()[kind]
        with self.assertRaises(InvalidSignature):
            verify_account_endpoint(event, dict(cut, root_key="00" * 32))
        kind = "ak.realm.organization"
        with self.assertRaises(InvalidSignature):
            check(kind, organization=dict(snapshots()[kind]["organization"], public_key=b64(bytes(32))))
        kind = "ak.applet.registration"
        with self.assertRaises(InvalidSignature):
            check(kind, controller_key=b64(bytes(32)))
        from tools.checks.event_authority import registration_transcript

        cut = snapshots()[kind]
        transcript = registration_transcript(events[kind]["input"], cut)
        for name, value in (("applet-package", cut["package"]), ("applet-registration-epoch-transcript", transcript)):
            validator(name).validate(value)
        kind = "ak.agent.action_approve"
        check(kind, committed_at=events[kind]["input"]["payload"]["expires_at"])

    def test_exact_partition(self):
        roots = document("fixtures/crypto-signature-fixture.json")["event_cases"]
        kinds = [r["input"]["kind"] for r in self.cases] + [r["event_kind"] for r in roots]
        self.assertCountEqual(kinds, list(self.rows))
        self.assertEqual(set(snapshots()), set(kinds))
        self.assertEqual(len({r["case_id"] for r in self.cases}), len(self.cases))
        for kind, info in collect_event_evidence(ART).items():
            self.assertEqual(info["tiers"], {"shape_only", "cryptographic_proof",
                                            "admission_and_state"}, kind)

    def test_cross_object_bindings(self):
        events = {case["input"]["kind"]: case["input"] for case in self.cases}
        for kind in ("ak.audit.erasure_receipt", "ak.mimi.room_binding",
                     "ak.space.create", "ak.capability.grant", "ak.agent.action_approve"):
            event = copy.deepcopy(events[kind])
            event["scope_ref"]["realm_id"] = "different"
            with self.assertRaisesRegex(ValueError, "realm binding"):
                check_bindings(event)
        for kind in ("ak.agent.provision", "ak.agent.action_request"):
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

    def observe(self, row):
        if hasattr(self, "observations"):
            self.observations.append({"case_id": row["case_id"], "assertions": 1})

    def test_atomic_admission_and_replay(self):
        for case in self.cases:
            body = case["input"]
            with self.subTest(kind=body["kind"]):
                pre = case["prestate"]
                grant = pre["verified_authority"]
                self.assertEqual(case["public_key_hex"], grant["public_key_hex"])
                proof = dict(verification_method=authorized_method(grant), created_at=body["created_at"],
                             signature=case["expected_signature"])
                event = body
                self.assertEqual(event["producer_proof"], proof)
                self.assertEqual(event["event_id"], case["expected_event_id"])
                validator().validate(event)
                row = self.rows[body["kind"]]
                journal = {}

                cut = snapshots()[event["kind"]]

                def run(context, candidate=event, current=cut):
                    return submit(candidate, row, self.private, context, journal, current)

                for mutation, altered in mutations(event, cut):
                    with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                        run(pre, current=altered)
                    self.assertFalse(journal)

                observed = []
                for attempt in range(2):
                    # A previously accepted exact retry never reuses the
                    # expired authority to make a second write.
                    decision, state = run(pre, current=cut if not attempt else dict(cut, current_generation=0))
                    observed.append(decision)
                    self.assertEqual(state, case["expected_state"])
                    self.assertEqual(journal, {event["event_id"]: case["expected_state"]})
                raw = unb64(proof["signature"])
                bad = dict(proof, signature=b64(bytes([raw[0] ^ 1]) + raw[1:]))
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
                for key, reason in (("positions", "snapshot"), ("revision", "lineage" if body["kind"].startswith("ak.contact.") else "revision"),
                                    ("generation", "generation"),
                                    ("pending_request", "request"), ("existing_request", "request"),
                                    ("readable_position", "position")):
                    if key in pre:
                        stale = dict(pre, **{key: [] if key == "positions" else -1})
                        with self.assertRaisesRegex(ValueError, reason):
                            run(stale)
                self.assertFalse(journal)
                self.observe(case)

    def test_discussion_writes(self):
        cases = document("fixtures/event-acceptance-fixture.json")["discussion_writes"]
        track = validator("event-payload")
        schema = track.evolve(schema=track.schema["$defs"]["track_name"])
        self.assertTrue(schema.is_valid("discussion"))
        for name in cases["forbidden_track_names"]:
            self.assertFalse(schema.is_valid(name))
        self.assertEqual(set(cases["kinds"]), {"ak.message.create", "ak.message.revise",
            "ak.message.redact", "ak.reaction.add", "ak.reaction.remove"})
        for row in cases["cases"]:
            if not row.get("visible", True):
                result = "not_found"
            elif row["state"] != "active":
                result = "strand_not_active"
            elif ("discussion" not in row["tracks"]
                  or not row["tracks"]["discussion"].get("enabled", True)):
                result = "discussion_track_disabled"
            else:
                result = "accepted"
            self.assertEqual(result, row["expected"])
            self.observe(row)

    def test_read_cursor_merge(self):
        from itertools import permutations

        scenario, = document("fixtures/event-acceptance-fixture.json")["read_cursor_merge"]
        self.assertTrue(scenario["candidates"])

        def apply(current, sequence, target, index, floor):
            candidate = index.get(target)
            if candidate is None or (current and candidate[0] == current[0] and candidate[1] != current[1]):
                return current, sequence, "temporarily_unavailable"
            if candidate[0] < floor:
                return current, sequence, "param_invalid"
            if current and (current[0], *current[2:]) >= (candidate[0], *candidate[2:]):
                return current, sequence, None
            return candidate, sequence + 1, None

        for order in permutations(scenario["candidates"]):
            winner, sequence = None, 0
            for candidate in order:
                result, next_sequence, rejection = apply(winner, sequence, candidate[1],
                                                          {candidate[1]: candidate}, 10)
                self.assertIsNone(rejection)
                self.assertEqual(next_sequence, sequence + int(winner != result))
                winner, sequence = result, next_sequence
            self.assertEqual(winner, scenario["winner"])
            index = {"below_floor": [9, "below_floor"], "position_conflict": [11, "position_conflict"]}
            for target, expected in scenario["refusals"].items():
                self.assertEqual(apply(winner, sequence, target, index, 10), (winner, sequence, expected))
        self.observe(scenario)


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--case-results"]:
        EventAcceptance.setUpClass()
        runner = EventAcceptance()
        runner.observations = []
        runner.test_exact_partition()
        runner.test_atomic_admission_and_replay()
        runner.test_discussion_writes()
        runner.test_read_cursor_merge()
        print(json.dumps(runner.observations))
    else:
        unittest.main()
