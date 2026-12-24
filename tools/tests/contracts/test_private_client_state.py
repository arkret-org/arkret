"""Executable private account state transitions and binding checks."""
from copy import deepcopy
import json
import unittest
from urllib.parse import urlsplit

from tools.artifact_lint.core import ARTIFACTS, schema_validator


def read(name):
    return json.loads((ARTIFACTS / name).read_bytes())


def dispatch(steps):
    phase, revision, executor = "pending", 1, "A"
    local, saved, candidate = None, None, None
    accepted = set()
    attempts = 0
    for step in steps:
        if step == "other_due":
            if executor == "B":
                raise ValueError("wrong trace actor")
        elif step == "prepare":
            if phase != "pending" or not executor:
                raise ValueError("not eligible")
            attempts += 1
            saved = (revision, executor, f"frozen-{attempts}".encode())
            local = "prepared"
        elif step in ("edit", "cancel"):
            if phase == "pending":
                revision += 1
                if step == "cancel":
                    phase = "deleted"
        elif step in ("lock", "lose_lock_reply"):
            if saved[:2] != (revision, executor) or phase != "pending":
                local = "obsolete"
            else:
                revision += 1
                phase, candidate = "dispatching", saved
                local = "locked" if step == "lock" else None
        elif step == "restart":
            local = None
        elif step == "recover":
            if phase == "dispatching" and candidate == saved and saved[1] == executor:
                local = "locked"
            elif revision != saved[0]:
                local = "obsolete"
        elif step in ("send", "lose_send_reply"):
            if local == "locked" and candidate == saved and saved[1] == executor:
                accepted.add(saved[2])
                local = "sent" if step == "send" else None
        elif step == "revoke":
            executor = None
        elif step == "takeover":
            if executor is None and phase == "pending":
                executor = "B"
                revision += 1
            elif phase == "dispatching":
                local = "unknown"
        elif step == "history" or isinstance(step, dict):
            expected = dict(kind="ak.message.create", realm="R", strand="S", actor="me",
                            device=candidate[1], revision=candidate[0], window=True, content="plan",
                            signature=True, commit=True, decryption=True, event_id=candidate[2])
            observed = expected.copy()
            if isinstance(step, dict):
                observed[step["history_mismatch"]] = None
            local = "cleared" if observed == expected and candidate[2] in accepted else "unknown"
        else:
            raise ValueError(step)
    return [attempts, len(accepted), local]


def evaluate(action, args):
    if action == "dispatch":
        return dispatch(args)
    if action == "draft":
        local, current, *trusted = args
        if trusted == [False]:
            return [current[0], current[2], local[2]]
        return [current[0] + 1, max((local, current), key=lambda v: v[1])[2]]
    if action == "value":
        schema = schema_validator(ARTIFACTS / "schemas/personal-productivity.schema.json",
                                  "#/$defs/" + args["kind"])
        return schema.is_valid(args)
    if action == "dismiss":
        rev, present, *expected = args
        outcomes, changes = [], 0
        for seen in expected:
            if present and seen != rev:
                outcomes.append(409)
                continue
            outcomes.append(204)
            if present:
                present = False
                changes += 1
                rev += 1
        return outcomes + [rev, changes]
    if action == "revoke":
        actor, target, active, rotation = args
        if not rotation or not active:
            return 409
        return 200 if target in (1, 2) and actor <= target else 403
    if action == "package":
        start, end, cert_ms, now, *enabled = args
        if enabled == [False]:
            return False
        return start <= now < end and end - start <= 2592000 and end * 1000 <= cert_ms
    if action == "budget":
        anchor, not_before, now, duration = args
        return now >= not_before and (duration is None or
                                     (anchor is not None and anchor <= now < anchor + duration))
    if action == "segments":
        channels = {"account_data_events", "station_cas", "device_lists", "notifications"}
        completed, visible = set(), []
        for page in args:
            frame = {"channels": page, "completed_channels": page}
            if completed.intersection(page):
                raise ValueError("duplicate completion")
            completed.update(frame["completed_channels"])
            visible.extend(frame.get("items", []))
        return [completed == channels, len(visible)]
    if action == "cursor":
        source, requested = args
        return source == requested
    if action == "generation":
        entries, live = args
        return [[agent, value] for agent, generation, value in entries if live.get(agent) == generation]
    if action == "admission":
        agent, valid_key = args
        return 403 if agent else 204 if valid_key else 422
    if action == "register":
        revision, items, insert, target, requests = deepcopy(args)
        items.append(insert)
        revision += 1
        codes, frames = [], []
        for seen in requests:
            if target in items and seen != revision:
                conflict = {"current_revision": revision, "current_entry": items[items.index(target)]}
                assert conflict["current_entry"] == target
                codes.append(409)
                continue
            if target in items:
                items.remove(target)
                revision += 1
                frames.append((target, revision))
            codes.append(204)
        return [codes, revision, items, len(frames)]
    if action == "baseline":
        return max(args, key=lambda row: row[0])[1]
    if action == "permissions":
        entries, agent = args
        return "blocked" if entries is None else dict(entries).get(agent)
    if action == "page":
        count, limit = args
        rows = [("realm", f"strand-{i:04}") for i in reversed(range(count))]
        first = sorted(rows)[:limit]
        return len(sorted(row for row in rows if row > first[-1])[:limit])
    raise ValueError(action)


class PrivateState(unittest.TestCase):
    def test_execution(self):
        cases = read("fixtures/private-client-state-fixture.json")["cases"]
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(evaluate(case["action"], case["input"]), case["expected"])
        corrupted = deepcopy(next(x for x in cases if x["case_id"] == "lost_lock_reply"))
        corrupted["expected"][1] += 1
        self.assertNotEqual(evaluate(corrupted["action"], corrupted["input"]), corrupted["expected"])

    def test_lineage(self):
        for row in read("fixtures/temporal-session-budget-fixture.json")["anchor_cases"]:
            self.assertEqual(evaluate("budget", [row["session_anchor_at"], 100, row["now"], row["limit"]]),
                             row["expected"], row["case_id"])

    def test_routes(self):
        import yaml
        doc = yaml.safe_load((ARTIFACTS / "openapi/arkret-service-api.openapi.yaml").read_bytes())
        for route, verb, statuses in [
            ("account/viewer", "get", {"400"}),
            ("calls/media-tokens/issue", "post", {"404", "410"}),
            ("account-data/entries/dismiss", "post", {"204", "409", "422", "403"}),
        ]:
            operation = doc["paths"]["/_arkret/self/" + route][verb]
            self.assertTrue(statuses <= operation["responses"].keys())
        self.assertNotIn("content", operation["responses"]["204"])

    def test_directory(self):
        query = schema_validator(ARTIFACTS / "schemas/directory-operations.schema.json",
                                 "#/$defs/directory_search_realms_request_body")
        self.assertTrue(query.is_valid({"query": "\u4e91"}))
        for invalid in ({}, {"query": ""}, {"query": "  "}):
            self.assertFalse(query.is_valid(invalid))
        shape = schema_validator(ARTIFACTS / "schemas/service-operation-dtos.schema.json",
                                 "#/$defs/PublicRealmMetadata/properties/public_locator")
        def valid(uri):
            try:
                parsed = urlsplit(uri)
                return (shape.is_valid(uri) and bool(parsed.hostname) and parsed.port != 0
                        and not parsed.netloc.endswith(":"))
            except ValueError:
                return False
        self.assertTrue(valid("https://example.org:443/"))
        for bad in ("http://example.org/", "javascript:alert(1)", "https://user@example.org/",
                    "https://example.org:0/", "https://example.org:99999/"):
            self.assertFalse(valid(bad))

    def test_reaction_and_pin(self):
        def valid(key, value):
            return schema_validator(ARTIFACTS / "schemas/event-payload.schema.json",
                                    "#/$defs/" + key).is_valid(value)
        self.assertTrue(valid("pin_note_plaintext", ""))
        self.assertTrue(valid("pin_note_plaintext", "x" * 2048))
        self.assertFalse(valid("pin_note_plaintext", "x" * 2049))
        sample = {"key": "like", "remove_add_event_ids": [
            "ak:event:Af-qizSfVETcKiliXG093VVneO4nQF194ZXGkMWJijix"]}
        self.assertFalse(valid("reaction_add_encrypted_payload_plaintext", sample))
        self.assertTrue(valid("reaction_remove_encrypted_payload_plaintext", sample))

    def test_projection(self):
        plans = read("registry/contract-registry.json")["current_state_registry"]["snapshot_projections"]
        for field, expected in (("methods", "recovery_policy"), ("rules", "policy")):
            selected = [name for name, plan in plans.items() if plan.get("source_state_kind") == "policy"
                        and set(plan["discriminator"]["required"]) <= {field}]
            self.assertEqual(selected, [expected])


    def test_station_closure(self):
        profiles = read("profiles/conformance-profiles.json")["profile_requirements"]
        station = profiles["ak.profile.station.v1"]

        def expand(name, key):
            profile = profiles["ak.profile." + name + ".v1"]
            return set(profile[key]).union(*(expand(parent[11:-3], key)
                                             for parent in profile.get("inherits", [])))

        def missing(key):
            old = expand("chat_mvp", key) | expand("kanban_mvp", key)
            self.assertTrue(old)
            return old - expand("station", key)

        for field in ("required_event_kinds", "required_schemas", "required_fixtures"):
            self.assertEqual(missing(field), set())
        station["required_event_kinds"].remove("ak.message.create")
        self.assertEqual(missing("required_event_kinds"), {"ak.message.create"})
        registry = read("registry/event-kind-registry.json")
        private = "ak.account_data.set"
        self.assertIn(private, registry["actor_private_contracts"]["event_writes"])
        event = next(e for e in registry["event_kinds"] if e["event_kind"] == private)
        self.assertIn("wire_scope:" + event["wire_scope"],
                      profiles["ak.profile.station_events_api.v1"]["shared_event_ingress_rejected_kinds"])
        operations = profiles["ak.profile.agent_runtime.v1"]["operation_requirements"]
        self.assertTrue(operations)
        self.assertEqual({op["direction"] for op in operations}, {"consume"})

    def test_anchor_integrity_and_credential_binding(self):
        from tools.checks.check_opaque_session_grant import credential_digest, jcs_text
        row, other = read("fixtures/session-grant-issuance-fixture.json")["accepted_vectors"][:2]
        metadata = row["metadata"]
        self.assertEqual(jcs_text(metadata), row["canonical_metadata_utf8"])
        self.assertNotEqual(credential_digest(other["session_grant"]), row["credential_digest"])
        altered = dict(metadata, session_anchor_at="2026-08-08T12:10:00.000Z")
        self.assertNotEqual(jcs_text(altered), row["canonical_metadata_utf8"])
        from tools.generators.lib.session_grant_reference import GrantError, validate_metadata
        with self.assertRaises(GrantError):
            validate_metadata(altered)
        shape = schema_validator(ARTIFACTS / "schemas/service-operation-dtos.schema.json",
                                 "#/$defs/SessionGrantMetadata")
        self.assertTrue(shape.is_valid(metadata))
        del metadata["session_anchor_at"]
        self.assertFalse(shape.is_valid(metadata))

    def test_worker_rechecks_current_authority(self):
        live, completed = {"root": 0, "A": 1, "B": 1}, set()

        def commit(transaction, actor, target):
            if transaction in completed:
                return "replay"
            if actor not in live or target not in live or actor == target or len(live) <= 1:
                return "reject"
            if evaluate("revoke", [live[actor], live[target], True, True]) != 200:
                return "reject"
            del live[target]
            completed.add(transaction)
            return "committed"

        self.assertEqual(commit(1, "A", "B"), "committed")
        self.assertEqual(commit(2, "B", "A"), "reject")
        self.assertEqual(commit(1, "A", "B"), "replay")
        self.assertEqual(live, {"root": 0, "A": 1})

    def test_register_selectors_and_sidecar_head(self):
        dismiss = schema_validator(ARTIFACTS / "schemas/account-data-operations.schema.json",
                                   "#/$defs/station_cas_entry_dismiss_request_body")
        item = dict(account_data_key="ak.account.holder_quarantine", expected_entry_revision="4",
                    dismiss_entry_key="sha256:" + "a" * 64)
        dismiss.validate(item)
        self.assertFalse(dismiss.is_valid(dict(item, account_data_key="ak.account.invite_delivery")))
        rows = read("fixtures/event-acceptance-fixture.json")["event_cases"]
        case = next(x for x in rows if "source_context_ref" in x["input"]["payload"])
        attach = schema_validator(ARTIFACTS / "schemas/event-payload.schema.json",
                                  "#/$defs/sidecar_context_attach_payload")
        first = dict(source_context_ref=case["input"]["payload"]["source_context_ref"], revision=1)
        attach.validate(first)
        head = case["expected_event_id"]
        self.assertFalse(attach.is_valid(dict(first, predecessor_event_id=head)))
        self.assertFalse(attach.is_valid(dict(first, revision=2)))
        attach.validate(dict(first, revision=2, predecessor_event_id=head))

    def test_revision_sources(self):
        def next_revision(current, offered, source):
            if source == "proof":
                return current
            if offered == current + 1 or source == "authenticated_snapshot" and offered > current:
                return offered
            raise ValueError("revision conflict")

        with self.assertRaises(ValueError):
            next_revision(4, 6, "local")
        self.assertEqual(next_revision(4, 6, "authenticated_snapshot"), 6)
        self.assertEqual(next_revision(4, 4, "proof"), 4)
        self.assertEqual(next_revision(4, 5, "scope_update"), 5)

    def test_field_table_mutations(self):
        from pathlib import Path
        from unittest.mock import patch
        from tools.artifact_lint.prose_field_tables import Lint, check_prose_field_tables, SPEC_ROOT
        path = SPEC_ROOT / "zh/models/sidecar.md"
        original = Path.read_text
        text = original(path, encoding="utf-8")
        lines = text.splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.startswith("| `source_realm_id`"))
        a, b = lines[index:index + 2]
        for modified, message in [
            (text + "\n| field | required |\n| --- | --- |\n| `sample_id` | yes |\n", "unregistered"),
            (text.replace(a, ""), "omits"),
            (text.replace(a + b, b + a), "order"),
            (text.replace(a, a.replace("yes", "no")), "requiredness"),
        ]:
            def changed(file, *args, **kwargs):
                return modified if file == path else original(file, *args, **kwargs)
            lint = Lint()
            with patch.object(Path, "read_text", changed):
                check_prose_field_tables(lint)
            self.assertTrue(any(message in error for error in lint.errors), lint.errors)
