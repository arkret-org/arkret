"""Executable grant-lineage and active Reaction state conformance."""

from __future__ import annotations

from tools.checks.snapshot_pages import manifest_of, validate_checkpoint
import copy
import json

from tools.generators.generate_reaction_current_fixture import (
    ACTOR, ANCHOR, OTHER, REALM, STREAM, TARGET, VECTOR, apply, build_fixture, event, jcs, revision,
    sign_snapshot, typed_id,
)
from tools.generators.lib.grant_lineage import run_case as run_grant_case
from tools.generators.regenerate_detached_object_signature_kat import KEY_A_SEED, OLD_VM, make_signature
from .call_current import schema_validator, verify_detached, verify_producer
from .core import ARTIFACTS, Lint, load_contract_json, load_json

GRANT_FIXTURE = ARTIFACTS / "fixtures/grant-lineage-lifetime-fixture.json"
REACTION_FIXTURE = ARTIFACTS / "fixtures/reaction-authority-order-fixture.json"
PROJECTION = {"kind": "set", "value_projection": {"kind": "object", "members": [
    {"name": "entries", "derivation": "reaction_effective_entries"}]}}


def verified_row(row, keys):
    """Cryptographic checks complement the caller's native authority gates."""
    event, commit = row["event"], row["commit"]
    verify_producer(event, keys["producer_public_key_b64u"])
    verify_detached(commit, "signature", keys["governance_public_key_b64u"], "ak.stream_commit_signature.v1")
    core = {key: value for key, value in commit.items() if key not in {"commit_id", "signature"}}
    if typed_id("stream_commit", core) != commit["commit_id"]:
        raise ValueError("Commit content identity")
    if event["scope_ref"] != STREAM:
        raise ValueError("scope_ref_mismatch")
    if (commit["event_id"] != event["event_id"] or commit["stream_ref"] != STREAM
            or event["scope_ref"]["realm_id"] != REALM
            or commit["stream_ref"]["realm_id"] != REALM or event["payload"]["target_ref"] != TARGET
            or event["kind"] not in {"ak.reaction.add", "ak.reaction.remove"}):
        raise ValueError("exact source and target")


class ReactionReference:
    """Station-side ordered current; this is not a client history reducer."""

    def __init__(self, keys, *, complete=True):
        self.keys = keys
        self.complete = complete
        self.checkpoint, self.head = 0, ANCHOR
        self.entries, self.current_revision, self.pending = [], None, {}
        self.known = {0: ANCHOR}

    def receive(self, row):
        verified_row(row, self.keys)
        commit = row["commit"]
        position = commit["stream_position"]
        if position in self.known and self.known[position] != commit["commit_id"]:
            raise ValueError("known position equivocation")
        if position <= self.checkpoint:
            return "ignore"
        if not self.complete:
            raise ValueError("partial baseline")
        if position > self.checkpoint + 1:
            if position in self.pending and self.pending[position] != row:
                raise ValueError("buffered equivocation")
            self.pending[position] = copy.deepcopy(row)
            return "buffer"
        self._next(row)
        while self.checkpoint + 1 in self.pending:
            self._next(self.pending.pop(self.checkpoint + 1))
        return "accept"

    def _next(self, row):
        commit = row["commit"]
        if commit["stream_position"] != self.checkpoint + 1 or commit["previous_commit_id"] != self.head:
            raise ValueError("stream continuity")
        self.entries = apply(self.entries, row)
        self.current_revision = revision(commit)
        self.checkpoint, self.head = commit["stream_position"], commit["commit_id"]
        self.known[self.checkpoint] = self.head

    def historical_read(self, row, readable_floor):
        verified_row(row, self.keys)
        if row["commit"]["stream_position"] < readable_floor:
            raise ValueError("history floor")
        return copy.deepcopy(row)

    def install(self, snapshot):
        validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
        verify_detached(manifest_of(snapshot), "signature", self.keys["governance_public_key_b64u"], "ak.realm_snapshot_signature.v1")
        unsigned = {key: value for key, value in manifest_of(snapshot).items() if key not in {"snapshot_id", "signature"}}
        if typed_id("realm_snapshot", unsigned) != snapshot["snapshot_id"]:
            raise ValueError("Snapshot content identity")
        if snapshot["snapshot_kind"] != "full_recovery" or snapshot["realm_id"] != REALM:
            raise ValueError("complete scoped baseline required")
        heads = [head for head in snapshot["visible_stream_heads"] if head["stream_ref"] == STREAM]
        rows = [row for row in snapshot["current_state_entries"]
                if row["selector"] == {"kind": "message_reactions", "target_ref": TARGET}]
        if len(heads) != 1 or len(rows) != 1:
            raise ValueError("complete exact target current")
        head, current = heads[0], rows[0]
        if head["stream_position"] < self.checkpoint:
            raise ValueError("checkpoint rollback")
        if head["stream_position"] == self.checkpoint and head["commit_id"] != self.head:
            raise ValueError("checkpoint equivocation")
        if current["revision"]["stream_position"] > head["stream_position"]:
            raise ValueError("row source bounds")
        entries = current["value"]["entries"]
        if set(current["value"]) != {"entries"}:
            raise ValueError("closed active value")
        seen, order = set(), []
        for entry in entries:
            if set(entry) != {"actor_id", "key", "source"}:
                raise ValueError("closed active entry")
            key = (jcs(entry["actor_id"]), entry["key"].encode("utf-8"))
            source = entry["source"]
            if key in seen or source["stream_ref"] != STREAM or source["stream_position"] > current["revision"]["stream_position"]:
                raise ValueError("unique actor/key and qualified source")
            seen.add(key)
            order.append(key)
        if order != sorted(order):
            raise ValueError("canonical entry order")
        if self.current_revision is not None:
            prior, incoming = self.current_revision, current["revision"]
            if incoming["stream_position"] < prior["stream_position"]:
                raise ValueError("current revision rollback")
            if ((incoming["stream_position"] == prior["stream_position"])
                    != (incoming["commit_id"] == prior["commit_id"])):
                raise ValueError("current revision equivocation")
            if incoming == prior and self.entries != entries:
                raise ValueError("same revision different value")
        self.entries = copy.deepcopy(entries)
        self.current_revision = copy.deepcopy(current["revision"])
        self.checkpoint, self.head = head["stream_position"], head["commit_id"]
        self.known[self.checkpoint] = self.head
        self.complete, self.pending = True, {}


def run_reaction_case(fixture, name):
    rows = copy.deepcopy(fixture["original_rows"])
    keys = fixture["test_keys"]
    model = ReactionReference(keys)
    snapshot = copy.deepcopy(fixture["checkpoints"][-1])
    try:
        if name == "resigned_reaction_wrong_target_realm":
            try:
                return model.receive(fixture["wrong_target_realm"])
            except ValueError as error:
                return str(error)
        if name == "complete_ordered_tail":
            for row in rows:
                model.receive(row)
            return "accept" if model.entries == [] and model.checkpoint == 6 else "reject"
        if name == "remove_keeps_empty_row":
            model.install(snapshot)
            return "accept" if not model.entries and model.current_revision == revision(rows[-1]["commit"]) else "reject"
        if name == "snapshot_then_tail":
            model.install(fixture["checkpoints"][3])
            for row in rows[4:]:
                model.receive(row)
            return "accept" if not model.entries else "reject"
        if name == "old_add_after_empty_cut":
            model.install(snapshot)
            return model.receive(rows[3])
        if name == "gap_before_remove":
            model.install(fixture["checkpoints"][3])
            outcome = model.receive(rows[5])
            if model.checkpoint != 4 or len(model.entries) != 2:
                return "reject"
            model.receive(rows[4])
            return outcome if model.checkpoint == 6 and not model.entries else "reject"
        if name == "same_position_equivocation":
            model.install(snapshot)
            core = {key: value for key, value in rows[-1]["commit"].items() if key not in {"commit_id", "signature"}}
            core["committed_at"] = "2026-11-14T00:00:01.000Z"
            commit = {"commit_id": typed_id("stream_commit", core), **core}
            commit["signature"], _ = make_signature("ak.stream_commit_signature.v1", commit, OLD_VM, KEY_A_SEED)
            return model.receive({"event": rows[-1]["event"], "commit": commit})
        if name == "producer_signature_tampered":
            rows[0]["event"]["payload"]["key"] = "wrong"
            return model.receive(rows[0])
        if name == "commit_signature_tampered":
            rows[0]["commit"]["committed_at"] = "2026-11-14T00:00:01.000Z"
            return model.receive(rows[0])
        if name == "snapshot_value_tampered":
            snapshot["current_state_entries"][0]["value"]["entries"] = fixture["checkpoints"][0]["current_state_entries"][0]["value"]["entries"]
            model.install(snapshot)
        elif name in {"duplicate_actor_key", "source_from_other_stream", "source_after_row_revision"}:
            snapshot = copy.deepcopy(fixture["checkpoints"][3])
            entries = snapshot["current_state_entries"][0]["value"]["entries"]
            if name == "duplicate_actor_key":
                entries[1]["actor_id"] = copy.deepcopy(entries[0]["actor_id"])
            elif name == "source_from_other_stream":
                entries[0]["source"]["stream_ref"]["realm_id"] = typed_id("realm", {"fixture": "wrong"})
            else:
                entries[0]["source"]["stream_position"] = 99
            model.install(sign_snapshot(snapshot))
        elif name == "partial_snapshot_not_installed":
            snapshot["snapshot_kind"] = "stream_history"
            model.install(sign_snapshot(snapshot))
        elif name == "history_scan_read_only":
            model.install(snapshot)
            before = copy.deepcopy(model.__dict__)
            model.historical_read(rows[3], 4)
            return "accept" if model.__dict__ == before else "reject"
        elif name == "same_principal_other_station":
            model.install(fixture["checkpoints"][3])
            return "accept" if len(model.entries) == 2 else "reject"
        elif name == "no_tombstone_or_payload_in_current":
            for current in fixture["checkpoints"]:
                model.install(current)
            return "accept" if model.entries == [] else "reject"
        elif name in {"floor_does_not_require_old_event", "nested_source_is_not_read_permission"}:
            model.install(fixture["checkpoints"][3])
            sources = [entry["source"]["stream_position"] for entry in model.entries]
            return "accept" if min(sources) < 4 and all(set(entry) == {"actor_id", "key", "source"} for entry in model.entries) else "reject"
        elif name == "exact_self_remove_across_window_and_epoch_keeps_other_entries":
            model.install(snapshot)
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            for r in exact_rows[:4]:
                model.receive(r)
            remaining_pairs = [(entry["actor_id"], entry["key"]) for entry in model.entries]
            expected_pairs = [
                (OTHER, exact_rows[2]["event"]["payload"]["key"]),
                (ACTOR, exact_rows[1]["event"]["payload"]["key"]),
            ]
            return "accept" if (
                remaining_pairs == expected_pairs
                and model.current_revision == revision(exact_rows[3]["commit"])
            ) else "reject"
        elif name == "exact_self_remove_wrong_station_or_other_author_source_stale":
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            entries = []
            for r in exact_rows[:3]:
                entries = apply(entries, r)
            # ACTOR attempts exact self-remove (no reaction_actor_id) referencing OTHER's source EventId -> failed_precondition, zero writes.
            bad_ev = event(
                ACTOR,
                "remove",
                99,
                key=exact_rows[2]["event"]["payload"]["key"],
                extra_payload={"expected_reaction_event_id": exact_rows[2]["event"]["event_id"]},
            )
            before = copy.deepcopy(entries)
            try:
                apply(entries, {"event": bad_ev}, capabilities={"ak.reaction.remove"})
            except ValueError as err:
                return str(err) if entries == before else "reject"
            return "reject"
        elif name == "exact_self_remove_concurrent_readd_stale":
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            entries = []
            for r in exact_rows[:3]:
                entries = apply(entries, r)
            # Concurrent re-add replaces ACTOR's tag_hour_0 source EventId before stale exact self-remove arrives.
            readd_ev = event(ACTOR, "add", 50, key=exact_rows[0]["event"]["payload"]["key"])
            readd_core = {
                "stream_ref": STREAM,
                "stream_position": 50,
                "previous_commit_id": exact_rows[2]["commit"]["commit_id"],
                "event_id": readd_ev["event_id"],
                "governance_generation": "0",
                "authority_ref": exact_rows[0]["commit"]["authority_ref"],
                "committed_at": readd_ev["created_at"],
            }
            readd_commit = {"commit_id": typed_id("stream_commit", readd_core), **readd_core}
            entries = apply(entries, {"event": readd_ev, "commit": readd_commit})
            before = copy.deepcopy(entries)
            try:
                apply(entries, exact_rows[3], capabilities={"ak.reaction.remove"})
            except ValueError as err:
                return str(err) if entries == before else "reject"
            return "reject"
        elif name == "explicit_reaction_actor_id_even_self_requires_remove_others":
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            entries = apply([], exact_rows[0])
            explicit_self_ev = event(
                ACTOR,
                "remove",
                60,
                key=exact_rows[0]["event"]["payload"]["key"],
                extra_payload={
                    "reaction_actor_id": ACTOR,
                    "expected_reaction_event_id": exact_rows[0]["event"]["event_id"],
                },
            )
            before = copy.deepcopy(entries)
            try:
                apply(
                    entries,
                    {"event": explicit_self_ev},
                    capabilities={"ak.reaction.remove"},
                )
            except ValueError as err:
                return str(err) if entries == before else "reject"
            return "reject"
        elif name == "exact_moderation_remove_deletes_only_targeted_entry":
            model.install(snapshot)
            exact_rows = copy.deepcopy(fixture["exact_removal_rows"])
            for r in exact_rows:
                model.receive(r)
            return "accept" if (
                len(model.entries) == 1
                and model.entries[0]["actor_id"] == ACTOR
                and model.entries[0]["key"] == exact_rows[1]["event"]["payload"]["key"]
                and model.current_revision == revision(exact_rows[-1]["commit"])
            ) else "reject"
        else:
            raise ValueError("unknown reference case")
    except Exception as exc:
        from cryptography.exceptions import InvalidSignature
        from jsonschema.exceptions import ValidationError
        if isinstance(exc, (ValueError, KeyError, TypeError, InvalidSignature, ValidationError)):
            return "reject"
        raise
    return "reject"


def check_grant_reaction(lint: Lint):
    try:
        grant = load_json(lint, GRANT_FIXTURE)
        for case in grant["cases"]:
            actual = run_grant_case(case, grant["path_basis"])
            if actual != case["expected"]:
                lint.fail(GRANT_FIXTURE, f"{case['name']}: expected {case['expected']}, got {actual}")
        fixture = load_json(lint, REACTION_FIXTURE)
        if fixture != build_fixture():
            raise ValueError("Reaction fixture differs from deterministic crypto output")
        for row in fixture["original_rows"] + fixture["exact_removal_rows"]:
            schema_validator(ARTIFACTS / "schemas/event-envelope.schema.json", "").validate(row["event"])
            payload_def = (
                "#/$defs/reaction_remove_payload"
                if row["event"]["kind"] == "ak.reaction.remove"
                else "#/$defs/reaction_payload"
            )
            schema_validator(ARTIFACTS / "schemas/event-payload.schema.json", payload_def).validate(row["event"]["payload"])
            schema_validator(ARTIFACTS / "schemas/stream-commit.schema.json", "").validate(row["commit"])
            verified_row(row, fixture["test_keys"])
        for snapshot in fixture["checkpoints"] + fixture["exact_removal_checkpoints"]:
            validate_checkpoint(snapshot, lambda ptr: schema_validator(ARTIFACTS / "schemas/realm-state-snapshot.schema.json", ptr))
            ReactionReference(fixture["test_keys"]).install(snapshot)
        for case in fixture["cases"]:
            actual = run_reaction_case(fixture, case["name"])
            if actual != case["expected"]:
                lint.fail(REACTION_FIXTURE, f"{case['name']}: expected {case['expected']}, got {actual}")
        contract = load_contract_json(lint, ARTIFACTS / "registry/contract-registry.json")
        writers = []
        for event in contract["event_kind_registry"]["event_kinds"]:
            for write in event.get("state_writes", []):
                if write["state_family"] == "message_reactions":
                    writers.append(event["event_kind"])
                    if write["state_projection"] != PROJECTION:
                        raise ValueError("Reaction writer is not the registered complete active receiver derivation")
        if sorted(writers) != ["ak.reaction.add", "ak.reaction.remove"]:
            raise ValueError("Reaction writer set")
        if fixture["covers_vectors"] != [VECTOR]:
            raise ValueError("Reaction vector owner")
    except Exception as exc:
        lint.fail(REACTION_FIXTURE, f"grant/Reaction conformance: {getattr(exc, 'message', str(exc))}")
