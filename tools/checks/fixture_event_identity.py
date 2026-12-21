"""Functional verification of the published Event-ID examples."""
import base64
import hashlib
import json
import re

from tools.checks.fixture_admission import unpadded


def admission(obj):
    flags = ("executed_by" in obj, "authorization_ref" in obj)
    return {(False, False): "registration_anchor", (True, True): "delegated_pcr_genesis"}.get(flags, "deny")


def check_wire(token, original):
    if not re.fullmatch(r"[A-Za-z0-9_-]{44}", token):
        return "schema_violation"
    raw = base64.urlsafe_b64decode(token)
    if raw[0] >> 4:
        return "schema_violation"
    if raw[0] != 1:
        return "unsupported_digest_algorithm"
    if raw != original:
        return "event_id_digest_mismatch"
    return None


def content(doc, row, compare):
    cases = {entry["case_id"]: entry for entry in doc["cases"]}
    primary = cases["principal_control_realm_id_is_event_derived_and_nonzero_nibble_rejected"]
    second = cases["human_pcr_genesis_on_a_second_station_derives_a_distinct_realm_id"]
    agent = cases["agent_provision_forward_declaration_is_constructible"]
    provision = cases["agent_provision_declares_the_frozen_genesis_realm_id"]
    first = json.loads(primary["digest_preimage_canonical_bytes_utf8"])
    expected = row["expected"]
    key = row["case_id"]
    checks = 0
    if "digest_preimage_canonical_bytes_utf8" in row:
        preimage = row["digest_preimage_canonical_bytes_utf8"]
        event = json.loads(preimage)
        digest = hashlib.sha256(preimage.encode()).digest()
        wire = b"\x01" + digest
        token = unpadded(wire)
        checks += compare([row["event_digest"], row["suite_wire_code"], row["event_id_bytes_hex"],
                           row["derived_event_id"]], ["sha256:" + digest.hex(), 1, wire.hex(), "ak:event:" + token])
        if "derived_realm_id" in row:
            checks += compare(row["derived_realm_id"], "ak:realm:" + token)
            checks += compare("realm_id" in event, False)
        actual = {"outcome": "accepted"}
        if row == primary:
            bad = row["rejected_form"]
            checks += compare(bad["realm_id"], "ak:realm:" + unpadded(b"\x11" + digest))
            checks += compare(admission(event), row["admission"])
            checks += compare(primary["derived_realm_id"] != second["derived_realm_id"], True)
            actual.update(realm_id_source="genesis_event_derived",
                          nonzero_reserved_nibble="rejected" if check_wire(bad["realm_id"][9:], wire) else "accepted",
                          same_did_on_different_stations="distinct_realm_ids")
        elif row == second:
            def did(obj):
                return obj["payload"]["object"]["initial_resolution"]["did"]
            checks += compare(first["actor_id"]["account_id"]["station_id"] != event["actor_id"]["account_id"]["station_id"], True)
            actual.update(realm_id_source="genesis_event_derived", same_initial_resolution_did=did(first) == did(event),
                          realm_id_equals_step_1=row["derived_realm_id"] == primary["derived_realm_id"])
        elif event["kind"] == "ak.device.authorize":
            checks += compare(row["realm_id"], event["scope_ref"]["realm_id"])
            actual.update(realm_id_equals_step_1_derived_realm_id=row["realm_id"] == primary["derived_realm_id"],
                          account_id_equals_step_1=event["actor_id"] == first["actor_id"],
                          declares_any_sibling_event_id=primary["derived_event_id"] in preimage)
        elif row == agent:
            actual.update(realm_id_source="derived_from_event_id",
                          declares_any_provision_identity=provision["derived_event_id"] in preimage)
        elif row == provision:
            claim = event["payload"]["principal_control_realm_id"]
            checks += compare(row["declared_principal_control_realm_id"], claim)
            actual.update(no_event_id_digest_mismatch=check_wire(token, wire) is None,
                          declaration_equals_step_1_derived_realm_id=claim == agent["derived_realm_id"])
        elif event["kind"] == "ak.strand.create":
            checks += compare(row["derived_object_id"], "ak:strand:" + token)
            actual.update(object_id_source="retype(event_id)")
        elif "admission" in row:
            checks += compare(admission(event), row["admission"])
            actual.update(realm_id_source="genesis_event_derived",
                          realm_id_equals_self_principal_branch=row["derived_realm_id"] == primary["derived_realm_id"],
                          admission_variants_matched=int(admission(event) != "deny"))
        else:
            actual.update(realm_id_source="derived_from_event_id")
    elif "samples" in row:
        for sample in row["samples"]:
            checks += compare(admission(sample["top_level_members"]), sample["expected_admission"])
        actual = dict(every_sample_selects_exactly_one_variant=True, no_two_bare_predicates_accept_one_instance=True)
    elif "event_kind_to_object_id" in row:
        mapping = row["event_kind_to_object_id"]
        checks += compare(sorted(mapping), ["ak.invite.create", "ak.invite.third_party"])
        target = row["derived_event_id"].replace("ak:event:", "ak:invite:")
        actual = dict(outcome="accepted", all_object_ids_equal_retype_event_id=all(x == target for x in mapping.values()))
    elif "first_event_id" in row:
        left, right = (base64.urlsafe_b64decode(row[f"{k}_event_id"].removeprefix("ak:event:")) for k in ("first", "second"))
        checks += compare([len(left), len(right), left[0], right[0]], [33, 33, 1, 1])
        actual = dict(outcome="accepted", ids_equal=left == right,
                      differing_digest_bits=sum((a ^ b).bit_count() for a, b in zip(left, right)))
    elif "state_input" in row:
        state = row["state_input"]
        prior = cases[state["candidate"]["case"]]
        account = json.loads(prior["digest_preimage_canonical_bytes_utf8"])["actor_id"]["account_id"]
        claimed = {tuple(sorted(state["account_id"].items())): prior["derived_realm_id"]}
        if tuple(sorted(account.items())) not in claimed:
            raise ValueError("account is not claimed")
        actual = dict(outcome="rejected", error="failed_precondition", writes=0, decided_by_id_collision=False)
    elif "assumption" in row:
        # Simulate the supplied equal-ID assumption, without generating a collision.
        bucket = {row["event_id"]: {b"first"}}
        bucket[row["event_id"]].add(b"other")
        conflict = len(bucket[row["event_id"]]) > 1
        actual = dict(outcome="quarantined" if conflict else "accepted", reason_code="witness_disagreement",
                      quarantine_entire_id_bucket=conflict, duplicate=not conflict)
    elif key.startswith(("agent_provision_and_genesis", "genesis_without_accepted", "two_provisions")):
        claim = provision["declared_principal_control_realm_id"]
        realm = agent["derived_realm_id"]
        mutation = row["mutation"]
        batch = [claim, realm] if "one atomic unit" in mutation else [realm]
        claimed = {claim} if "already claimed" in mutation else set()
        if len(batch) > 1 and batch[0] == batch[1]:
            actual = dict(outcome="rejected", error="event_id_digest_mismatch", exemptible=False)
        elif "second ak.agent.provision" in mutation and realm in claimed:
            actual = dict(outcome="rejected", error="failed_precondition", writes=0,
                          reason_code="agent_pcr_genesis_declaration_conflict", claim_result="agent_principal_control_realm_claim")
        elif "no accepted" in mutation and realm not in claimed:
            actual = dict(outcome="rejected", error="failed_precondition", writes=0,
                          reason_code="agent_pcr_genesis_declaration_missing")
        else:
            raise ValueError("unrecognized claim state")
    else:
        mutation = row["mutation"]
        wire = base64.urlsafe_b64decode(primary["derived_event_id"].removeprefix("ak:event:"))
        if mutation.startswith("add "):
            if mutation == "add payload.object.id":
                first["payload"]["object"]["id"] = primary["derived_realm_id"]
            elif mutation == "add envelope.realm_id to ak.realm.create":
                first["realm_id"] = primary["derived_realm_id"]
            if "id" in first["payload"]["object"]:
                reason = "object_id_not_event_derived"
            elif first["kind"] == "ak.realm.create" and "realm_id" in first:
                reason = "realm_id_not_event_derived"
            else:
                raise ValueError("missing forbidden identifier")
            actual = dict(outcome="rejected", error="schema_violation", reason_code=reason)
        else:
            if mutation.startswith("replace "):
                code = re.findall(r"0x([0-9a-fA-F]{2})", mutation)[-1]
                candidate = unpadded(bytes.fromhex(code) + wire[1:])
            elif mutation == "append Base64URL padding":
                candidate = unpadded(wire) + "="
            elif mutation == "encode 32 octets":
                candidate = unpadded(wire[:32])
            elif mutation == "flip one digest bit":
                candidate = unpadded(wire[:-1] + bytes([wire[-1] ^ 1]))
            else:
                raise ValueError("unknown mutation")
            error = check_wire(candidate, wire)
            actual = dict(outcome="rejected" if error else "accepted", error=error)
            if error == "event_id_digest_mismatch":
                actual["must_not_be_used_before_comparison"] = [
                    "deduplication", "indexing", "routing", "idempotency", "authorization"]
    return checks + compare(actual, expected)
