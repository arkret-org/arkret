from __future__ import annotations

import sys
import unittest


# --- Suite section: check_forbidden_wire_contexts ---
"""Mutation tests for the context vocabulary gate."""

import copy
import json
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from tools.artifact_lint.foundation import vocabulary_errors

CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS = Path(__file__).resolve().parents[3] / 'spec/v1/artifacts'


class ForbiddenWireContextTests(unittest.TestCase):
    def setUp(self):
        self.registry = json.loads((CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'registry/forbidden-wire-fields.json').read_text(encoding='utf-8'))

    def test_current_vocabulary_resolves(self):
        self.assertEqual(vocabulary_errors(self.registry, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas'), [])

    def test_unknown_context_and_dangling_schema_fail(self):
        changed = copy.deepcopy(self.registry)
        changed['entries'][0]['context'] = 'private_unregistered_scope'
        self.assertTrue(vocabulary_errors(changed, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas'))
        changed = copy.deepcopy(self.registry)
        changed['context_definitions']['strand_payload']['selectors'][0]['schema_ref'] = 'message.schema.json#/$defs/missing'
        self.assertTrue(vocabulary_errors(changed, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas'))

    def test_missing_matcher_is_not_interpreted_from_id(self):
        del self.registry['entries'][0]['match']
        self.assertTrue(vocabulary_errors(self.registry, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas'))

    def test_nonexistent_instance_domain_fails_even_when_schema_exists(self):
        self.registry['context_definitions']['strand_payload']['selectors'][0]['instance_pointer'] = '/nonexistent/container'
        self.assertTrue(vocabulary_errors(self.registry, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas'))

    def test_consistently_renamed_noncanonical_vocabulary_is_rejected(self):
        changed = copy.deepcopy(self.registry)
        previous = 'event_payload'
        invalid = 'event-payload'
        kinds = changed['context_matching']['document_kinds']
        kinds[kinds.index(previous)] = invalid
        for definition in changed['context_definitions'].values():
            for selector in definition.get('selectors', []):
                if selector['document_kind'] == previous:
                    selector['document_kind'] = invalid
        self.assertTrue(any('strict snake_case' in error for error in vocabulary_errors(changed, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas')))
        changed = copy.deepcopy(self.registry)
        previous = 'strand_payload'
        invalid = 'strand-payload'
        changed['context_definitions'][invalid] = changed['context_definitions'].pop(previous)
        for entry in changed['entries']:
            if entry['context'] == previous:
                entry['context'] = invalid
        self.assertTrue(any('dotted snake_case' in error for error in vocabulary_errors(changed, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas')))

    def test_document_kind_namespace_is_nonempty_and_unique(self):
        for kinds in (None, [], ['wire', 'wire']):
            changed = copy.deepcopy(self.registry)
            changed['context_matching']['document_kinds'] = kinds
            self.assertTrue(vocabulary_errors(changed, CHECK_FORBIDDEN_WIRE_CONTEXTS_ARTIFACTS / 'schemas'))


# --- Suite section: test_clock_windows ---
"""Check current registry composition at admission and replay cuts."""

import json
import unittest
from copy import deepcopy
from unittest.mock import patch

from tools.artifact_lint import foundation as gate
from tools.artifact_lint.core import Lint
from tools.generators.protocol_time import PAGE


class ClockWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = json.loads(gate.CONTRACT.read_text("utf-8"))
        registry = cls.catalog[gate.REGISTRY_KEY]
        cls.rows = {r["scenario_id"].split(".")[2]: r for r in registry["scenarios"]}
        cls.sizes = {t["tolerance_id"]: t["value"] for t in registry["tolerances"]}

    def bound(self, name):
        return self.sizes[self.rows[name]["tolerance_id"]]

    def test_table_drift(self):
        read = gate.read_text
        page = gate.SPEC_ROOT / PAGE
        with patch.object(gate, "read_text", lambda p: read(p).replace("30000", "30001") if p == page else read(p)):
            lint = Lint()
            gate.check_protocol_time_tolerance_closure(lint)
        self.assertTrue(any("clock table drift" in error for error in lint.errors))

    def test_no_private_budget(self):
        catalog = deepcopy(self.catalog)
        rows = catalog[gate.REGISTRY_KEY]["scenarios"]
        row = next(r for r in rows if r["scenario_id"] == self.rows["realm_current_assertion"]["scenario_id"])
        row["window"]["max_elapsed_ms"] += 1
        load = gate.load_json
        with patch.object(gate, "load_json", lambda lint, p: catalog if p == gate.CONTRACT else load(lint, p)):
            lint = Lint()
            gate.check_protocol_time_tolerance_closure(lint)
        self.assertTrue(any("window boundaries" in error for error in lint.errors))

    def test_realm_online(self):
        key = "realm_current_assertion"
        w = self.rows[key]["window"]

        def valid(delta, life=60000, elapsed=1):
            return (delta <= self.bound(key) and 0 < life <= w["max_lifetime_ms"]
                    and delta + life > 0 and 0 <= elapsed < min(life, w["max_elapsed_ms"]))

        for delta in (525, 30000, -59999):
            self.assertTrue(valid(delta))
        for delta in (30001, -60000):
            self.assertFalse(valid(delta))
        self.assertFalse(valid(0, 60001))
        self.assertFalse(valid(0, 0))
        self.assertFalse(valid(0, elapsed=30000))
        self.assertFalse(valid(0, 5000, 5000))

    def test_commit_floor_and_replay(self):
        def accept(previous, expiry):
            commit = max(100000, previous)
            return (130000 <= commit + self.bound("mls_claim_commit")
                    and 130000 <= commit + self.bound("approval_commit")
                    and commit < expiry, commit <= 100000 + self.bound("signal_commit"))
        self.assertEqual(accept(90000, 130000), (True, True))
        self.assertEqual(accept(140000, 130000), (False, False))
        self.assertEqual(self.bound("mls_claim_commit"), self.bound("mls_claim_replay"))

    def test_hlc_exhaustion(self):
        limit = self.rows["hlc_hard_limit"]["window"]["max_logical"]
        self.assertEqual(limit, 0xffff)
        self.assertLessEqual(0xfffe + 1, limit)
        self.assertGreater(0xffff + 1, limit)


# --- Suite section: test_consent_media_time ---
"""Business cuts exercised against the current protocol time registry."""

import json
from pathlib import Path
import unittest


ART = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"
TEST_CONSENT_MEDIA_TIME_REGISTRY = json.loads((ART / "registry/contract-registry.json").read_bytes())[
    "protocol_time_tolerance_registry"
]
SCENARIOS = {r["scenario_id"]: r for r in TEST_CONSENT_MEDIA_TIME_REGISTRY["scenarios"]}
LIMITS = {r["tolerance_id"]: r["value"] for r in TEST_CONSENT_MEDIA_TIME_REGISTRY["tolerances"]}


def scenario(name):
    return SCENARIOS[f"ak.time_tolerance.{name}.v1"]


def usable(name, issued, expiry, now, *, elapsed=None, upstream=None, revoked=False):
    """Elapsed is measured from the local request start, never from a remote timestamp."""
    entry = scenario(name)
    window = entry["window"]
    if revoked or now >= expiry or (upstream is not None and expiry > upstream):
        return False
    if not 0 < expiry - issued <= window["max_lifetime_ms"]:
        return False
    if issued - now > LIMITS[entry["tolerance_id"]]:
        return False
    if window["elapsed"] == "request":
        return elapsed is not None and 0 <= elapsed < min(window["max_elapsed_ms"], expiry - issued)
    return window["elapsed"] == "unknown" and elapsed is None


class ConsentMediaTime(unittest.TestCase):
    def test_request_bound_read_and_invitation_release(self):
        for name, lifetime in (
            ("consent_human_read", 30000),
            ("consent_signed_read", 60000),
            ("call_invitation_admission", 60000),
        ):
            with self.subTest(name=name):
                row = scenario(name)
                self.assertEqual(row["window"]["expiry"], "strict")
                self.assertEqual(row["direction"], "future_only")
                self.assertTrue(usable(name, 30000, 30000 + lifetime, 0, elapsed=14999))
                self.assertFalse(usable(name, 30001, 30001 + lifetime, 0, elapsed=1))
                self.assertFalse(usable(name, 0, lifetime + 1, 0, elapsed=1))
                self.assertFalse(usable(name, 0, lifetime, lifetime, elapsed=1))
                self.assertFalse(usable(name, 0, lifetime, 0, elapsed=15000))
                self.assertFalse(usable(name, 0, lifetime, 0))
                self.assertFalse(usable(name, 0, 6000, 0, elapsed=6000))
                self.assertFalse(usable(name, 0, lifetime, 0, elapsed=1, upstream=lifetime - 1))

    def test_human_read_is_not_portable(self):
        defs = json.loads((ART / "schemas/consent-operations.schema.json").read_bytes())["$defs"]
        unsigned = defs["human_self_consent_current_read_response_body"]
        self.assertNotIn("proof", unsigned["properties"])
        self.assertNotIn("governance_generation", unsigned["properties"])
        self.assertFalse(unsigned["additionalProperties"])
        self.assertIn("proof", defs["consent_current_read_response_body"]["required"])
        self.assertFalse(usable("consent_human_read", 0, 60000, 0, elapsed=1))

    def test_original_proxy_window_cannot_restart_on_retry(self):
        original_deadline = 20000
        name = "consent_proxy_write"
        self.assertTrue(usable(name, 0, 20000, 19999, upstream=original_deadline))
        self.assertFalse(usable(name, 0, 20000, 20000, upstream=original_deadline))
        self.assertFalse(usable(name, 5000, 25000, 20000, upstream=original_deadline))
        self.assertFalse(usable(name, 0, 20000, 1, elapsed=0))
        self.assertEqual(scenario(name)["window"]["max_lifetime_ms"], 30000)

    def test_single_hop_publish_and_media_cut(self):
        for name, lifetime in (("consent_publish", 30000), ("consent_admission_cut", 10000)):
            with self.subTest(name=name):
                self.assertTrue(usable(name, 0, lifetime, lifetime - 1))
                self.assertFalse(usable(name, 0, lifetime, lifetime))
                self.assertFalse(usable(name, 0, lifetime + 1, 0))
                self.assertFalse(usable(name, 0, lifetime, 1, elapsed=0))
                self.assertFalse(usable(name, 0, lifetime, 1, upstream=lifetime - 1))
                self.assertFalse(usable(name, 0, lifetime, 1, revoked=True))

    def test_capture_commit_deadline_and_local_consumption(self):
        for name in ("capture_start", "capture_dek"):
            with self.subTest(name=name):
                self.assertEqual(scenario(name)["window"]["expiry"], "strict")
                self.assertFalse(usable(name, 0, 30000, 35000))
                self.assertTrue(usable(name, 20000, 50000, 35000))
                self.assertFalse(usable(name, -25000, 5000, 6000))
                self.assertFalse(usable(name, 0, 30000, 30000))
                self.assertFalse(usable(name, 0, 30001, 29999))
                self.assertFalse(usable(name, 0, 30000, 10000, upstream=10000))
                self.assertFalse(usable(name, 0, 30000, 1000, revoked=True))
                self.assertFalse(usable(name, 0, 30000, 1000, elapsed=0))


# --- Suite section: test_event_kind_verb_form_lint ---
"""Mutation tests for the event-kind terminal-segment (verb_form) registration.

The prose claimed a machine-readable registration that did not exist, and the
readable exception table itself had drifted. Classification is mandatory for
every active kind precisely so that lint can tell a lawful omission from a new
past participle nobody registered; an English suffix scan cannot, because
``bound`` and ``withheld`` are irregular.
"""


import copy
import inspect
import json
import sys
import unittest
from pathlib import Path

TEST_EVENT_KIND_VERB_FORM_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_KIND_VERB_FORM_LINT_ROOT))

from tools.artifact_lint import foundation as lint_artifacts
from tools.artifact_lint import runner

TEST_EVENT_KIND_VERB_FORM_LINT_ARTIFACTS = TEST_EVENT_KIND_VERB_FORM_LINT_ROOT / "spec" / "v1" / "artifacts"
CONTRACT_REGISTRY = TEST_EVENT_KIND_VERB_FORM_LINT_ARTIFACTS / "registry" / "contract-registry.json"
EVENT_KIND_REGISTRY = TEST_EVENT_KIND_VERB_FORM_LINT_ARTIFACTS / "registry" / "event-kind-registry.json"
COMMON_FIELDS = TEST_EVENT_KIND_VERB_FORM_LINT_ROOT / "spec" / "v1" / "zh" / "models" / "common-fields.md"


def _test_event_kind_verb_form_lint_load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class EventKindVerbFormLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = _test_event_kind_verb_form_lint_load(CONTRACT_REGISTRY)
        self.generated = _test_event_kind_verb_form_lint_load(EVENT_KIND_REGISTRY)
        self.real_load_json = lint_artifacts.load_json

    def tearDown(self) -> None:
        lint_artifacts.load_json = self.real_load_json

    def _run(self, contract: dict, generated: dict) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == CONTRACT_REGISTRY:
                return contract
            if path == EVENT_KIND_REGISTRY:
                return generated
            return self.real_load_json(lint, path)

        lint_artifacts.load_json = fake_load_json
        lint = lint_artifacts.Lint()
        lint_artifacts.check_event_kind_verb_form_registration(lint)
        return list(lint.errors)

    def _rows(self, contract: dict) -> list[dict]:
        return contract["event_kind_registry"]["event_kinds"]

    def _row(self, contract: dict, event_kind: str) -> dict:
        for row in self._rows(contract):
            if row["event_kind"] == event_kind:
                return row
        raise AssertionError(event_kind)

    # --- committed tree -------------------------------------------------

    def test_committed_registration_passes(self) -> None:
        self.assertEqual(self._run(self.contract, self.generated), [])

    def test_gate_runs_from_the_artifact_lint_entry_point(self) -> None:
        self.assertIs(
            runner.check_event_kind_verb_form_registration,
            lint_artifacts.check_event_kind_verb_form_registration,
        )
        self.assertIn(
            "check_event_kind_verb_form_registration(lint)",
            inspect.getsource(runner.main),
        )

    def test_every_active_kind_carries_a_classification(self) -> None:
        rows = self._rows(self.contract)
        self.assertTrue(rows)
        for row in rows:
            self.assertIn(row.get("verb_form"), lint_artifacts.EVENT_KIND_VERB_FORMS, row)

    # --- truth-source mutations -----------------------------------------

    def test_missing_verb_form_is_rejected(self) -> None:
        contract = copy.deepcopy(self.contract)
        self._row(contract, "ak.message.create").pop("verb_form")
        failures = self._run(contract, self.generated)
        self.assertTrue(
            any("ak.message.create must declare verb_form" in failure for failure in failures),
            failures,
        )

    def test_illegal_verb_form_value_is_rejected(self) -> None:
        contract = copy.deepcopy(self.contract)
        self._row(contract, "ak.message.create")["verb_form"] = "imperative"
        failures = self._run(contract, self.generated)
        self.assertTrue(
            any("found 'imperative'" in failure for failure in failures), failures
        )

    def test_past_participle_without_rationale_is_rejected(self) -> None:
        contract = copy.deepcopy(self.contract)
        self._row(contract, "ak.audit.accessed").pop("verb_form_rationale")
        failures = self._run(contract, self.generated)
        self.assertTrue(
            any(
                "ak.audit.accessed declares verb_form=past_participle without" in failure
                for failure in failures
            ),
            failures,
        )

    def test_blank_rationale_is_rejected(self) -> None:
        contract = copy.deepcopy(self.contract)
        self._row(contract, "ak.audit.accessed")["verb_form_rationale"] = "   "
        failures = self._run(contract, self.generated)
        self.assertTrue(
            any("without a non-empty verb_form_rationale" in failure for failure in failures),
            failures,
        )

    def test_fabricated_rationale_on_a_base_verb_is_rejected(self) -> None:
        contract = copy.deepcopy(self.contract)
        self._row(contract, "ak.message.create")["verb_form_rationale"] = "reads like a notice"
        failures = self._run(contract, self.generated)
        self.assertTrue(
            any("MUST NOT carry a verb_form_rationale" in failure for failure in failures),
            failures,
        )

    # --- generated projection -------------------------------------------

    def test_generated_projection_drift_is_rejected(self) -> None:
        generated = copy.deepcopy(self.generated)
        for row in generated["event_kinds"]:
            if row["event_kind"] == "ak.contact.accepted":
                row["verb_form"] = "base"
        failures = self._run(self.contract, generated)
        self.assertTrue(
            any(
                "generated verb_form registration for 'ak.contact.accepted' drifted" in failure
                for failure in failures
            ),
            failures,
        )

    def test_generated_projection_dropping_the_field_is_rejected(self) -> None:
        generated = copy.deepcopy(self.generated)
        for row in generated["event_kinds"]:
            row.pop("verb_form", None)
            row.pop("verb_form_rationale", None)
        failures = self._run(self.contract, generated)
        self.assertTrue(any("drifted from" in failure for failure in failures), failures)

    # --- readable table --------------------------------------------------

    def test_prose_table_closes_over_exactly_the_registered_set(self) -> None:
        kinds, errors = lint_artifacts.prose_past_participle_event_kinds(
            COMMON_FIELDS.read_text(encoding="utf-8")
        )
        self.assertEqual(errors, [])
        registered = {
            row["event_kind"]
            for row in self._rows(self.contract)
            if row.get("verb_form") == "past_participle"
        }
        self.assertEqual(kinds, registered)

    def test_merged_prose_row_is_rejected(self) -> None:
        text = COMMON_FIELDS.read_text(encoding="utf-8").replace(
            "| `ak.contact.requested` |",
            "| `ak.contact.requested` / `.accepted` |",
            1,
        )
        _, errors = lint_artifacts.prose_past_participle_event_kinds(text)
        self.assertTrue(
            any("merges several kinds" in error for error in errors), errors
        )

    def test_prose_row_dropped_from_the_table_is_rejected(self) -> None:
        text = COMMON_FIELDS.read_text(encoding="utf-8")
        kinds, _ = lint_artifacts.prose_past_participle_event_kinds(text)
        self.assertIn("ak.contact.requested", kinds)
        stripped = "\n".join(
            line for line in text.splitlines() if "`ak.contact.requested`" not in line
        )
        reduced, errors = lint_artifacts.prose_past_participle_event_kinds(stripped)
        self.assertEqual(errors, [])
        self.assertNotIn("ak.contact.requested", reduced)


# --- Suite section: test_lint_artifacts_runtime ---
"""Focused tests for lint runtime classification and response-shape inference."""


import sys
import unittest
from pathlib import Path

TEST_LINT_ARTIFACTS_RUNTIME_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_LINT_ARTIFACTS_RUNTIME_ROOT))

from tools.artifact_lint import bindings, core


class LintArtifactsRuntimeTest(unittest.TestCase):
    def test_success_shape_uses_response_media_type(self) -> None:
        self.assertEqual(
            bindings.infer_openapi_success_shape(
                "get",
                {
                    "application/x-ndjson": {
                        "schema": {"$ref": "../schemas/signal-envelope.schema.json"}
                    }
                },
            ),
            "event_stream",
        )
        self.assertEqual(
            bindings.infer_openapi_success_shape(
                "get",
                {"application/octet-stream": {"schema": {"type": "string"}}},
            ),
            "binary_stream",
        )
        self.assertEqual(
            bindings.infer_openapi_success_shape("head", {}),
            "metadata_headers",
        )

    def test_unrelated_kind_is_not_classified_as_event(self) -> None:
        lint = core.Lint()
        core.check_event_envelope_candidates(
            lint,
            TEST_LINT_ARTIFACTS_RUNTIME_ROOT / "synthetic.json",
            {"kind": "ak.typing", "ciphertext": "opaque"},
            {"ak.message.create"},
        )
        self.assertEqual(lint.errors, [])

    def test_event_identity_fields_enable_event_kind_validation(self) -> None:
        lint = core.Lint()
        core.check_event_envelope_candidates(
            lint,
            TEST_LINT_ARTIFACTS_RUNTIME_ROOT / "synthetic.json",
            {
                "event_id": "ak:event:00000000-0000-7000-8000-000000000000",
                "producer_proof": {},
                "scope_ref": {"kind": "realm", "realm_id": "ak:realm:AYj1hkGaeWVFOEdto3Hsqc1nmIwSKd3TswkkqrnOkPa-"},
                "kind": "ak.unknown",
                "payload": {},
            },
            {"ak.message.create"},
        )
        self.assertTrue(
            any("unregistered Event.kind: ak.unknown" in error for error in lint.errors),
            lint.errors,
        )

    def test_rejected_case_may_contain_intentionally_invalid_event(self) -> None:
        lint = core.Lint()
        core.check_event_envelope_candidates(
            lint,
            TEST_LINT_ARTIFACTS_RUNTIME_ROOT / "synthetic.json",
            {
                "input": {
                    "event": {
                        "event_id": "ak:event:00000000-0000-7000-8000-000000000000",
                        "producer_proof": {},
                        "scope_ref": {"kind": "realm", "realm_id": "ak:realm:AYj1hkGaeWVFOEdto3Hsqc1nmIwSKd3TswkkqrnOkPa-"},
                        "kind": "ak.typing",
                        "payload": {},
                    }
                },
                "expected": {"decision": "reject"},
            },
            {"ak.message.create"},
        )
        self.assertEqual(lint.errors, [])


# --- Suite section: test_lint_check_reachability ---
"""Every `check_*` in `artifact_lint` must be reachable from a real lint phase.

`c473e3c4` deleted two lines from the phase call table in `runner.py` and left
both `check_*` functions sitting in `fixtures.py`. Python does not diagnose an
unused top-level function, the files still existed, and no test asserted that a
check is actually scheduled, so two gates disappeared while the suite stayed
green.

The entry point modelled here is the phase call table that `runner.main()` hands
to `run_lint_phase` — not the import list. Only call edges count: importing a
name, mentioning it in a string, or binding it without calling it does not wire
a check up, and a pair of checks that only call each other stays unreachable.
The analysis therefore proves reachability over the supported call forms; it
does not claim that every Python branch executes, nor that a reached check is
correct.
"""


import ast
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[2] / "artifact_lint"
CHECK_PREFIX = "check_"


def _called_names(node: ast.AST) -> set[str]:
    """Every function name invoked in a call position under `node`.

    Helpers count as edges — a registered check may reach another check through
    one — but only in a call position: a bare reference is not an edge.
    """
    names: set[str] = set()
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func = child.func
        if isinstance(func, ast.Name):
            names.add(func.id)
        elif isinstance(func, ast.Attribute):
            names.add(func.attr)
    return names


def _phase_roots(runner_source: str) -> set[str]:
    """Checks the phase call table actually schedules."""
    tree = ast.parse(runner_source)
    roots: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name != "run_lint_phase":
            continue
        for argument in list(node.args) + [keyword.value for keyword in node.keywords]:
            roots |= _called_names(argument)
    return roots


def _defined_and_edges(sources: dict[str, str]) -> tuple[set[str], dict[str, set[str]]]:
    defined: set[str] = set()
    edges: dict[str, set[str]] = {}
    for source in sources.values():
        tree = ast.parse(source)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            called = _called_names(node)
            called.discard(node.name)
            edges.setdefault(node.name, set()).update(called)
            if node.name.startswith(CHECK_PREFIX):
                defined.add(node.name)
    for name, called in edges.items():
        edges[name] = called & set(edges)
    return defined, edges


def scheduled_check_roots(sources: dict[str, str], runner_source: str) -> set[str]:
    """Declared check functions invoked from phase arguments."""
    defined, _ = _defined_and_edges(sources)
    return _phase_roots(runner_source) & defined


def unreachable_checks(sources: dict[str, str], runner_source: str) -> set[str]:
    """`check_*` definitions no phase can reach over supported call edges."""
    defined, edges = _defined_and_edges(sources)
    reachable: set[str] = set()
    frontier = [name for name in _phase_roots(runner_source) if name in edges]
    while frontier:
        name = frontier.pop()
        if name in reachable:
            continue
        reachable.add(name)
        frontier.extend(edges.get(name, ()))
    return defined - reachable


def _package_sources() -> dict[str, str]:
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(PACKAGE.glob("*.py"))
    }


class LintCheckReachabilityTest(unittest.TestCase):
    def test_every_check_is_reachable_from_a_real_phase(self) -> None:
        sources = _package_sources()
        orphans = unreachable_checks(sources, sources["runner.py"])
        self.assertEqual(
            sorted(orphans),
            [],
            "these check_* functions are defined but no lint phase can reach them; "
            "register them in runner.main()'s phase call table, call them from a "
            "registered check, or delete them together with the obligation they guarded",
        )

    def test_phase_roots_are_not_empty(self) -> None:
        sources = _package_sources()
        self.assertTrue(scheduled_check_roots(sources, sources["runner.py"]))


RUNNER = """
def main():
    run_lint_phase(1, 1, "p", [("a", lambda: check_registered(lint))])
"""


class ReachabilityAnalysisTest(unittest.TestCase):
    """The gate must fail on each way a check loses its wiring."""

    def test_registered_check_is_reachable(self) -> None:
        sources = {"m.py": "def check_registered(lint):\n    pass\n", "runner.py": RUNNER}
        self.assertEqual(scheduled_check_roots(sources, RUNNER), {"check_registered"})
        self.assertEqual(unreachable_checks(sources, RUNNER), set())

    def test_non_check_calls_do_not_count_as_check_roots(self) -> None:
        runner = RUNNER.replace("check_registered", "phase_label")
        self.assertEqual(scheduled_check_roots({"runner.py": runner}, runner), set())

    def test_indirect_call_through_a_registered_check_is_reachable(self) -> None:
        sources = {
            "m.py": (
                "def check_registered(lint):\n"
                "    helper(lint)\n"
                "def helper(lint):\n"
                "    check_indirect(lint)\n"
                "def check_indirect(lint):\n"
                "    pass\n"
            ),
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), set())

    def test_deleting_the_last_call_fails_even_with_the_import_kept(self) -> None:
        sources = {
            "m.py": (
                "from .other import check_orphan\n"
                "def check_registered(lint):\n"
                "    pass\n"
            ),
            "other.py": "def check_orphan(lint):\n    pass\n",
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), {"check_orphan"})

    def test_name_bound_but_never_called_is_not_wiring(self) -> None:
        sources = {
            "m.py": (
                "def check_registered(lint):\n"
                "    table = [check_orphan]\n"
                "    return table\n"
                "def check_orphan(lint):\n"
                "    pass\n"
            ),
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), {"check_orphan"})

    def test_mention_in_a_string_is_not_wiring(self) -> None:
        sources = {
            "m.py": (
                "def check_registered(lint):\n"
                "    return 'check_orphan'\n"
                "def check_orphan(lint):\n"
                "    pass\n"
            ),
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), {"check_orphan"})

    def test_self_call_is_not_wiring(self) -> None:
        sources = {
            "m.py": (
                "def check_registered(lint):\n"
                "    pass\n"
                "def check_orphan(lint):\n"
                "    check_orphan(lint)\n"
            ),
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), {"check_orphan"})

    def test_isolated_mutual_calls_are_not_wiring(self) -> None:
        sources = {
            "m.py": (
                "def check_registered(lint):\n"
                "    pass\n"
                "def check_left(lint):\n"
                "    check_right(lint)\n"
                "def check_right(lint):\n"
                "    check_left(lint)\n"
            ),
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), {"check_left", "check_right"})

    def test_unwiring_a_helper_orphans_what_it_reached(self) -> None:
        sources = {
            "m.py": (
                "def check_registered(lint):\n"
                "    pass\n"
                "def helper(lint):\n"
                "    check_downstream(lint)\n"
                "def check_downstream(lint):\n"
                "    pass\n"
            ),
            "runner.py": RUNNER,
        }
        self.assertEqual(unreachable_checks(sources, RUNNER), {"check_downstream"})

    def test_import_list_alone_is_not_a_phase_root(self) -> None:
        runner = "from .m import check_orphan\n\ndef main():\n    run_lint_phase(1, 1, 'p', [])\n"
        sources = {"m.py": "def check_orphan(lint):\n    pass\n", "runner.py": runner}
        self.assertEqual(unreachable_checks(sources, runner), {"check_orphan"})


# --- Suite section: test_openapi_typed_id_carrier_lint ---
"""Mutation tests for the typed-ID contract closure over the OpenAPI mirror.

The OpenAPI document is a published external contract, but the typed-ID gates
only globbed ``artifacts/schemas``. That gap let the mirror reject the canonical
44-character Event-derived token while accepting a UUID shape the protocol
declares permanently invalid. Each case below corrupts the OpenAPI document the
way that drift actually looks and asserts the gate rejects it, plus asserts the
gates really run from the artifact-lint entry point.
"""


import copy
import inspect
import sys
import unittest
from pathlib import Path
from typing import Any, Callable

TEST_OPENAPI_TYPED_ID_CARRIER_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_OPENAPI_TYPED_ID_CARRIER_LINT_ROOT))

from tools.artifact_lint import foundation as lint_artifacts
from tools.artifact_lint import runner

TEST_OPENAPI_TYPED_ID_CARRIER_LINT_ARTIFACTS = TEST_OPENAPI_TYPED_ID_CARRIER_LINT_ROOT / "spec" / "v1" / "artifacts"
OPENAPI = TEST_OPENAPI_TYPED_ID_CARRIER_LINT_ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml"

RETIRED_UUIDV8 = "[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
TEST_OPENAPI_TYPED_ID_CARRIER_LINT_PRODUCER_UUIDV7 = lint_artifacts.PRODUCER_UUID_PAYLOAD_REGEX
TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN = lint_artifacts.EVENT_TOKEN_PAYLOAD_REGEX


class OpenApiTypedIdCarrierLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.real_documents = lint_artifacts.typed_id_validation_documents

    def tearDown(self) -> None:
        lint_artifacts.typed_id_validation_documents = self.real_documents

    # --- helpers --------------------------------------------------------

    def _documents(self) -> list[tuple[Path, Any]]:
        return self.real_documents(lint_artifacts.Lint())

    def _mutate_openapi(
        self, mutate: Callable[[dict], None]
    ) -> list[tuple[Path, Any]]:
        documents: list[tuple[Path, Any]] = []
        for path, document in self._documents():
            if path == OPENAPI:
                document = copy.deepcopy(document)
                mutate(document)
            documents.append((path, document))
        return documents

    def _run(
        self,
        check: Callable[[Any], None],
        documents: list[tuple[Path, Any]] | None = None,
    ) -> list[str]:
        if documents is not None:
            lint_artifacts.typed_id_validation_documents = lambda lint: documents
        lint = lint_artifacts.Lint()
        check(lint)
        return list(lint.errors)

    # --- committed tree -------------------------------------------------

    def test_committed_artifacts_pass(self) -> None:
        self.assertEqual(
            self._run(lint_artifacts.check_id_form_wire_schema_alignment), []
        )
        self.assertEqual(
            self._run(lint_artifacts.check_typed_id_carrier_sweep_closure), []
        )

    def test_openapi_is_inside_the_typed_id_carrier_sweep(self) -> None:
        self.assertIn(OPENAPI, [path for path, _ in self._documents()])

    def test_openapi_text_carries_no_retired_uuidv8_pattern(self) -> None:
        self.assertNotIn(RETIRED_UUIDV8, OPENAPI.read_text(encoding="utf-8"))

    def test_gates_run_from_the_artifact_lint_entry_point(self) -> None:
        self.assertIs(
            runner.check_id_form_wire_schema_alignment,
            lint_artifacts.check_id_form_wire_schema_alignment,
        )
        self.assertIs(
            runner.check_typed_id_carrier_sweep_closure,
            lint_artifacts.check_typed_id_carrier_sweep_closure,
        )
        source = inspect.getsource(runner.main)
        self.assertIn("check_id_form_wire_schema_alignment(lint)", source)
        self.assertIn("check_typed_id_carrier_sweep_closure(lint)", source)
        self.assertIn("check_typed_id_prefix_registry_closure(lint)", source)

    # --- OpenAPI id_form mutations --------------------------------------

    def test_retired_uuidv8_pattern_in_openapi_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["EventId"]["pattern"] = (
                f"^ak:event:{RETIRED_UUIDV8}$"
            )

        failures = self._run(
            lint_artifacts.check_id_form_wire_schema_alignment,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "validates event-derived ak:event with a UUID payload" in failure
                for failure in failures
            ),
            failures,
        )

    def test_producer_uuid_pattern_on_an_event_derived_kind_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["RealmId"]["pattern"] = (
                f"^ak:realm:{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_PRODUCER_UUIDV7}$"
            )

        failures = self._run(
            lint_artifacts.check_id_form_wire_schema_alignment,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "validates event-derived ak:realm with a UUID payload" in failure
                for failure in failures
            ),
            failures,
        )

    def test_event_token_pattern_on_a_producer_allocated_kind_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["MutationProbe"] = {
                "type": "string",
                "pattern": f"^ak:device:{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN}$",
            }

        failures = self._run(
            lint_artifacts.check_id_form_wire_schema_alignment,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "validates producer-allocated ak:device with a 44-character token payload"
                in failure
                for failure in failures
            ),
            failures,
        )

    def test_single_polluted_union_branch_in_openapi_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["MutationProbe"] = {
                "type": "string",
                "pattern": (
                    f"^(ak:(realm|space):{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN}"
                    f"|ak:strand:{RETIRED_UUIDV8}|did:.+)$"
                ),
            }

        failures = self._run(
            lint_artifacts.check_id_form_wire_schema_alignment,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "validates event-derived ak:strand with a UUID payload" in failure
                for failure in failures
            ),
            failures,
        )
        self.assertFalse(
            any("ak:realm with a UUID payload" in failure for failure in failures),
            failures,
        )

    def test_carrier_behind_a_local_ref_is_swept_at_its_definition(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["MutationProbe"] = {
                "type": "string",
                "pattern": f"^ak:strand:{RETIRED_UUIDV8}$",
            }
            document["components"]["schemas"]["MutationProbeHolder"] = {
                "type": "object",
                "properties": {
                    "strand_id": {
                        "allOf": [{"$ref": "#/components/schemas/MutationProbe"}]
                    }
                },
            }

        failures = self._run(
            lint_artifacts.check_id_form_wire_schema_alignment,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "validates event-derived ak:strand with a UUID payload" in failure
                for failure in failures
            ),
            failures,
        )

    # --- OpenAPI prefix closure mutation --------------------------------

    def test_unregistered_typed_id_prefix_in_openapi_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["MutationProbe"] = {
                "type": "string",
                "pattern": f"^ak:evt:{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN}$",
            }

        failures = self._run(
            lint_artifacts.check_typed_id_prefix_registry_closure,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "accepts unregistered typed ID prefix 'ak:evt:'" in failure
                for failure in failures
            ),
            failures,
        )

    def test_unregistered_typed_id_prefix_in_an_openapi_enum_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["MutationProbe"] = {
                "type": "string",
                "enum": ["ak:not_a_registered_kind:probe"],
            }

        failures = self._run(
            lint_artifacts.check_typed_id_prefix_registry_closure,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "accepts unregistered typed ID prefix 'ak:not_a_registered_kind:'"
                in failure
                for failure in failures
            ),
            failures,
        )

    # --- sweep closure --------------------------------------------------

    def test_ref_outside_the_sweep_is_rejected(self) -> None:
        def mutate(document: dict) -> None:
            document["components"]["schemas"]["MutationProbe"] = {
                "$ref": "../registry/id-kind-registry.json#/typed_event_token_pattern"
            }

        failures = self._run(
            lint_artifacts.check_typed_id_carrier_sweep_closure,
            self._mutate_openapi(mutate),
        )
        self.assertTrue(
            any(
                "a document outside the typed ID carrier sweep" in failure
                for failure in failures
            ),
            failures,
        )

    # --- branch expansion ------------------------------------------------

    def test_union_expansion_reports_one_payload_per_kind(self) -> None:
        branches = lint_artifacts.typed_id_payload_branches(
            f"^ak:(realm|space|strand):{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN}$"
        )
        self.assertEqual(
            branches,
            [("realm", TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN), ("space", TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN), ("strand", TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN)],
        )

    def test_nested_union_expansion_keeps_each_payload(self) -> None:
        branches = lint_artifacts.typed_id_payload_branches(
            f"^((?:ak:(event):{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN}|ak:(receipt|policy):{TEST_OPENAPI_TYPED_ID_CARRIER_LINT_PRODUCER_UUIDV7})"
            "|(?:sha256|blake3):[0-9a-f]{64})$"
        )
        self.assertEqual(
            branches,
            [
                ("event", TEST_OPENAPI_TYPED_ID_CARRIER_LINT_EVENT_TOKEN),
                ("receipt", TEST_OPENAPI_TYPED_ID_CARRIER_LINT_PRODUCER_UUIDV7),
                ("policy", TEST_OPENAPI_TYPED_ID_CARRIER_LINT_PRODUCER_UUIDV7),
            ],
        )

    def test_open_kind_segment_yields_no_typed_branch(self) -> None:
        self.assertEqual(
            lint_artifacts.typed_id_payload_branches("^ak:[a-z][a-z0-9_]*:[A-Za-z0-9._:-]+$"),
            [],
        )


# --- Suite section: test_pcr_exposure_lint ---
"""Mutation tests for the Principal Control Realm outward-exposure gate.

The PCR write allowlist has always been closed; the read direction was not, so
an outward path could be added in prose and never be noticed. Each case below
corrupts the registry the way that failure would actually look and asserts the
gate rejects it.
"""


import copy
import json
import sys
import unittest
from pathlib import Path

TEST_PCR_EXPOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PCR_EXPOSURE_LINT_ROOT))

from tools.artifact_lint import foundation as lint_artifacts

TEST_PCR_EXPOSURE_LINT_ARTIFACTS = TEST_PCR_EXPOSURE_LINT_ROOT / "spec" / "v1" / "artifacts"
TEST_PCR_EXPOSURE_LINT_REGISTRY = TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "registry" / "contract-registry.json"
PROFILES = TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "profiles" / "conformance-profiles.json"


def _test_pcr_exposure_lint_load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


class PcrExposureLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _test_pcr_exposure_lint_load(TEST_PCR_EXPOSURE_LINT_REGISTRY)["event_kind_registry"]["pcr_exposure"]
        self.real_load_json = lint_artifacts.load_json

    def tearDown(self) -> None:
        lint_artifacts.load_json = self.real_load_json

    def _run(self, registry: object) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == TEST_PCR_EXPOSURE_LINT_REGISTRY:
                catalog = _test_pcr_exposure_lint_load(TEST_PCR_EXPOSURE_LINT_REGISTRY)
                catalog["event_kind_registry"]["pcr_exposure"] = registry
                return catalog
            return self.real_load_json(lint, path)

        lint_artifacts.load_json = fake_load_json
        lint = lint_artifacts.Lint()
        lint_artifacts.check_pcr_exposure_registry(lint)
        return list(lint.errors)

    def _mutate(self) -> dict:
        return copy.deepcopy(self.registry)

    def test_committed_registry_passes(self) -> None:
        self.assertEqual(self._run(self.registry), [])

    def test_migration_exposure_cannot_silently_include_human(self) -> None:
        registry = self._mutate()
        for row in registry["authorization_policies"]:
            if row["policy_id"].endswith("planned_handoff_participant.v1"):
                row["description"] = "Any PCR with valid signatures may migrate."
        self.assertTrue(any("must exclude Human" in error for error in self._run(registry)))

    def test_agent_controller_cannot_drop_native_subject_or_device_facts(self) -> None:
        for field in ("required_native_facts", "forbidden_surfaces"):
            registry = self._mutate()
            policy = next(x for x in registry["authorization_policies"] if x["policy_id"].endswith("current_agent_controller.v1"))
            policy[field].pop()
            self.assertTrue(any("every exact native qualification" in error for error in self._run(registry)))

    def test_agent_controller_cannot_become_public_peer_or_ordinary_read(self) -> None:
        for field, value in (("operation", "ak.peer.events.command.submit.v1"), ("authorization_policy_id", "ak.pcr_exposure_policy.public.v1"), ("anti_enumeration_policy_id", None)):
            registry = self._mutate()
            carrier = next(x for x in registry["event_kinds"][0]["exposures"] if x["authorization_policy_id"].endswith("current_agent_controller.v1"))
            carrier[field] = value
            self.assertTrue(any("two exact private Agent controller original" in error for error in self._run(registry)))

    def test_controller_cannot_read_holder_only_or_backup_kinds(self):
        for kind in ("ak.agent.provision", "ak.key_backup.active_series", "ak.device.authorize"):
            registry = self._mutate()
            kinds = {x["event_kind"]: x["exposures"] for x in registry["event_kinds"]}
            kinds[kind].extend(x for x in kinds["ak.agent.key.authorize"]
                               if x["authorization_policy_id"].endswith("current_agent_controller.v1"))
            self.assertTrue(any("outside the Agent controller" in error for error in self._run(registry)))

    def test_subject_policy_mutations_are_rejected(self) -> None:
        original = _test_pcr_exposure_lint_load(PROFILES)
        for mutation in ("human_transfer", "public_human_bundle", "agent_transfer", "agent_activation", "agent_public_bundle_ban", "unknown_fallback", "drop_org", "weaken_import", "unconditional_required"):
            with self.subTest(mutation=mutation):
                profiles = copy.deepcopy(original)
                profile = profiles["profile_requirements"]["ak.profile.principal_control_realm.v1"]
                policy = profile["pcr_governance_policy"]
                if mutation == "human_transfer":
                    policy["human"]["rejected_stages"].remove("activation")
                elif mutation == "public_human_bundle":
                    policy["human"]["rejected_stages"].remove("public_authority_bundle")
                elif mutation == "agent_transfer":
                    policy["transferable_provenance"].append({"purpose": "agent_control", "genesis_admission": "delegated_pcr_genesis", "authority_evidence": "accepted_controller_provision"})
                elif mutation == "agent_activation":
                    policy["agent"]["rejected_stages"].remove("activation")
                elif mutation == "agent_public_bundle_ban":
                    policy["agent"]["public_authority_bundle"] = "not_found"
                elif mutation == "unknown_fallback":
                    policy["unknown_provenance"] = "ordinary_realm"
                elif mutation == "drop_org":
                    policy["transferable_provenance"].pop(0)
                elif mutation == "weaken_import":
                    policy["transfer_preconditions"].remove("complete_frozen_import")
                else:
                    profile["required_event_kinds"].append("ak.realm.governance_station.change")

                def fake_load_json(lint, path):
                    if path == PROFILES:
                        return profiles
                    return self.real_load_json(lint, path)

                lint_artifacts.load_json = fake_load_json
                lint = lint_artifacts.Lint()
                lint_artifacts.check_pcr_governance_policy(lint)
                self.assertTrue(lint.errors)

    def test_allowlist_kind_without_exposure_decision_is_rejected(self) -> None:
        registry = self._mutate()
        registry["event_kinds"] = [
            row for row in registry["event_kinds"] if row["event_kind"] != "ak.policy.set"
        ]
        failures = self._run(registry)
        self.assertTrue(
            any("without an exposure decision" in failure for failure in failures), failures
        )

    def test_exposure_for_unwritable_kind_is_rejected(self) -> None:
        registry = self._mutate()
        registry["event_kinds"].append({"event_kind": "ak.message.create", "exposures": []})
        failures = self._run(registry)
        self.assertTrue(
            any("outside the PCR allowlist" in failure for failure in failures), failures
        )

    def test_unregistered_operation_is_rejected(self) -> None:
        registry = self._mutate()
        for row in registry["event_kinds"]:
            for exposure in row["exposures"]:
                if exposure.get("surface") == "operation":
                    exposure["operation"] = "ak.self.events.read.definitely_not_registered.v1"
                    break
            else:
                continue
            break
        failures = self._run(registry)
        self.assertTrue(
            any("is not a registered operation" in failure for failure in failures), failures
        )

    def test_unresolvable_json_pointer_is_rejected(self) -> None:
        registry = self._mutate()
        for row in registry["event_kinds"]:
            if row["exposures"] and row["exposures"][0].get("json_pointers"):
                row["exposures"][0]["json_pointers"] = ["/$defs/no_such_definition"]
                break
        failures = self._run(registry)
        self.assertTrue(
            any("does not resolve" in failure for failure in failures), failures
        )

    def test_unregistered_authorization_policy_is_rejected(self) -> None:
        registry = self._mutate()
        for row in registry["event_kinds"]:
            if row["exposures"]:
                row["exposures"][0]["authorization_policy_id"] = "ak.pcr_exposure_policy.made_up.v1"
                break
        failures = self._run(registry)
        self.assertTrue(
            any("authorization_policy_id is not registered" in failure for failure in failures),
            failures,
        )

    def test_missing_authorization_policy_is_not_read_as_public(self) -> None:
        registry = self._mutate()
        for row in registry["event_kinds"]:
            if row["exposures"]:
                row["exposures"][0].pop("authorization_policy_id", None)
                break
        failures = self._run(registry)
        self.assertTrue(
            any("authorization_policy_id is not registered" in failure for failure in failures),
            failures,
        )

    def test_operation_surface_without_direction_is_rejected(self) -> None:
        registry = self._mutate()
        for row in registry["event_kinds"]:
            for exposure in row["exposures"]:
                if exposure.get("surface") == "operation":
                    exposure.pop("direction", None)
                    break
            else:
                continue
            break
        failures = self._run(registry)
        self.assertTrue(
            any("direction must be request or response" in failure for failure in failures),
            failures,
        )

    def test_private_kind_reachable_through_a_registered_carrier_is_rejected(self) -> None:
        # The real regression shape: a carrier is widened to admit one more kind
        # while that kind is still declared PCR-private.
        registry = self._mutate()
        for row in registry["event_kinds"]:
            if row["event_kind"] == "ak.contact.requested":
                row["exposures"][0]["schema_ref"] = (
                    "schemas/contact-operations.schema.json#/$defs/peer_contact_submit_request_body"
                )
        for row in registry["event_kinds"]:
            if row["event_kind"] == "ak.contact.scope.update":
                row["exposures"] = []
        failures = self._run(registry)
        self.assertTrue(
            any("is reachable inside the outward carrier" in failure for failure in failures),
            failures,
        )

    def test_duplicate_event_kind_row_is_rejected(self) -> None:
        registry = self._mutate()
        registry["event_kinds"].append(copy.deepcopy(registry["event_kinds"][0]))
        failures = self._run(registry)
        self.assertTrue(
            any("duplicate event_kind rows" in failure for failure in failures), failures
        )


class PcrPrivateContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        registry = Registry()
        for path in (TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "schemas").glob("*.schema.json"):
            document = _test_pcr_exposure_lint_load(path)
            registry = registry.with_resource(document["$id"], Resource.from_contents(document))
        cls.schema = _test_pcr_exposure_lint_load(TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "schemas" / "consent-private-operations.schema.json")
        cls.authority = _test_pcr_exposure_lint_load(TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "schemas" / "authority-commit-operations.schema.json")
        cls.validator_type = Draft202012Validator
        cls.resources = registry

    def validator(self, definition: str):
        return self.validator_type(
            {"$ref": self.schema["$id"] + "#/$defs/" + definition},
            registry=self.resources,
        )

    def request(self) -> dict:
        return {
            "holder_account_id": {"principal_id": "ak:did_core:web:holder.example", "station_id": "ak:did_core:web:host.example"},
            "realm_id": "ak:realm:" + "A" * 44,
            "governance_generation": "1",
            "nonce": "A" * 22,
            "expires_at": "2026-10-15T00:00:30.000Z",
            "context": {
                "kind": "holder_session",
                "actor_id": {"kind": "account", "account_id": {"principal_id": "ak:did_core:web:holder.example", "station_id": "ak:did_core:web:host.example"}},
                "device_id": "ak:device:00000000-0000-7000-8000-000000000001",
            },
            "command": {"kind": "list", "body": {}},
        }

    def test_proxy_rejects_generic_commands_extra_fields_and_wrong_context(self) -> None:
        validator = self.validator("proxy_request_body")
        request = self.request()
        validator.validate(request)
        mutations = []
        for kind in ("account_data_write", "event_submit", "unknown"):
            changed = copy.deepcopy(request)
            changed["command"]["kind"] = kind
            mutations.append(changed)
        changed = copy.deepcopy(request)
        changed["command"]["body"]["content"] = {}
        mutations.append(changed)
        changed = copy.deepcopy(request)
        changed["context"] = {"kind": "station", "actor_id": {"kind": "service", "service_id": "ak:did_core:web:host.example"}}
        mutations.append(changed)
        changed = copy.deepcopy(request)
        changed["context"]["actor_id"] = {"kind": "service", "service_id": "ak:did_core:web:host.example"}
        mutations.append(changed)
        for changed in mutations:
            self.assertFalse(validator.is_valid(changed), changed)

    def test_effects_requires_all_nullable_cells(self) -> None:
        validator = self.validator("effects_response_body")
        outcome = {"kind": "effects", "body": {"holder_quarantine": None, "invite_delivery": None, "invite_receive_policy": None}}
        validator.validate(outcome)
        for field in outcome["body"]:
            changed = copy.deepcopy(outcome)
            del changed["body"][field]
            self.assertFalse(validator.is_valid(changed), field)
        self.assertFalse(validator.is_valid({"kind": "effects", "body": {}}))

    def test_effect_publication_is_closed_and_cannot_become_generic_rpc(self) -> None:
        validator = self.validator("effects_publish_request_body")
        proxy = self.request()
        request = {key: proxy[key] for key in ("holder_account_id", "realm_id", "governance_generation", "nonce")}
        request.update({
            "effective_stream_head": {"stream_ref": {"kind": "realm", "realm_id": proxy["realm_id"]}, "stream_position": 2, "commit_id": "ak:stream_commit:" + "A" * 44},
            "evaluated_at": "2026-10-15T00:00:00.000Z",
            "expires_at": "2026-10-15T00:00:30.000Z",
            "effects": {"holder_quarantine": None, "invite_delivery": None, "invite_receive_policy": None},
        })
        validator.validate(request)
        for key in request:
            changed = copy.deepcopy(request)
            del changed[key]
            self.assertFalse(validator.is_valid(changed), key)
        for key in request["effects"]:
            changed = copy.deepcopy(request)
            del changed["effects"][key]
            self.assertFalse(validator.is_valid(changed), key)
        for key in ("context", "command", "arbitrary_account_data"):
            changed = copy.deepcopy(request)
            changed[key] = {}
            self.assertFalse(validator.is_valid(changed), key)
        ack = self.validator("effects_publish_response_body")
        ack.validate({"request_digest": "sha256:" + "a" * 64, "status": "applied"})
        self.assertFalse(ack.is_valid({"request_digest": "sha256:" + "a" * 64, "status": "accepted"}))

    def test_presence_visibility_has_an_explicit_closed_consent_mode(self) -> None:
        schema = _test_pcr_exposure_lint_load(TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "schemas" / "presence-visibility.schema.json")
        validator = self.validator_type(schema)
        self.assertEqual(schema["properties"]["presence_visibility"]["enum"], ["public", "contacts_only", "consent_only", "nobody"])
        for value in schema["properties"]["presence_visibility"]["enum"]:
            validator.validate({"presence_visibility": value})
        self.assertFalse(validator.is_valid({"presence_visibility": "peer_filtered"}))
        self.assertFalse(validator.is_valid({"presence_visibility": "consent_only", "allowed_peers": []}))
        fixture = _test_pcr_exposure_lint_load(TEST_PCR_EXPOSURE_LINT_ARTIFACTS / "fixtures" / "consent-cache-invalidation-fixture.json")
        self.assertEqual(len(fixture["cases"]), 14)
        self.assertTrue(any("consent_only" in assertion for assertion in fixture["cases"][2]["assertions"]))

    def test_all_handoffs_require_the_salted_manifest_and_public_digest(self):
        request = self.authority["$defs"]["realm_authority_handoff_request_body"]
        self.assertIn("private_state", request["required"])
        self.assertNotIn("pcr_private_state", request["properties"])
        public = json.loads((Path(__file__).resolve().parents[3] /
                             "spec/v1/artifacts/schemas/realm-authority-handoff.schema.json").read_text(encoding="utf-8"))
        self.assertIn("private_state_digest", public["required"])
        for private in ("private_state", "pcr_private_state_digest", "historical_signer_facts_digest"):
            self.assertNotIn(private, public["properties"])


# --- Suite section: test_protocol_time_tolerance_closure ---
"""Mutation tests for the protocol-level clock-tolerance closure."""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_PROTOCOL_TIME_TOLERANCE_CLOSURE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PROTOCOL_TIME_TOLERANCE_CLOSURE_ROOT))

from tools.artifact_lint import foundation as gate
from tools.artifact_lint.core import Lint

SCENARIO = "ak.time_tolerance.probe.v1"
TOLERANCE = "ak.time_tolerance.probe_limit.v1"


def catalog() -> dict:
    return {
        "protocol_time_tolerance_registry": {
            "clock_tiers": {'exact_monotonic_cut': {'description': 'Zero-skew monotonic stream ordering, historical cuts, and local budget boundaries without future clock-skew allowance.', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['not_after_cut', 'not_applicable'], 'max_future_skew_ms': 0, 'min_window_ms': None, 'max_window_ms': None}, 'subsecond_handshake_burst': {'description': 'Ultra-short connection challenge and immediate consent-admission burst windows bounded between 5,000 ms and 10,000 ms.', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['future_only', 'not_applicable'], 'max_future_skew_ms': 30000, 'min_window_ms': 5000, 'max_window_ms': 10000}, 'short_liveness_attestation': {'description': 'Short-lived endpoint liveness, consent write/read, and media capture attestation windows bounded at 30,000 ms with up to 30,000 ms future clock-skew allowance.', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['future_only'], 'max_future_skew_ms': 30000, 'min_window_ms': 30000, 'max_window_ms': 30000}, 'interactive_assertion_lease': {'description': 'Interactive cross-service assertion, media lease, and erasure recovery windows bounded at 60,000 ms with 30,000 ms future clock-skew allowance.', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['future_only'], 'max_future_skew_ms': 30000, 'min_window_ms': 60000, 'max_window_ms': 60000}, 'standard_single_use_proof': {'description': 'Standard 300,000 ms (5-minute) single-use cryptographic proof, HTTP signature, DPoP, claim, and recovery ceremony windows with 30,000 ms future clock-skew allowance.', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['future_only'], 'max_future_skew_ms': 30000, 'min_window_ms': 300000, 'max_window_ms': 300000}, 'extended_exchange_session': {'description': 'Extended 600,000 ms to 900,000 ms (10-to-15-minute) cross-station state refresh, candidate exchange, history request, and media token lease windows (up to 630,000 ms remaining-lifetime ceiling including 30,000 ms skew).', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['future_only', 'not_applicable'], 'max_future_skew_ms': 30000, 'min_window_ms': 600000, 'max_window_ms': 900000}, 'bounded_future_skew_open_expiry': {'description': 'Bounded +30,000 ms future clock-skew ceiling where total lifetime is governed by an explicit object expires_at timestamp or monotonic state lifecycle rather than a fixed short window constant.', 'allowed_tolerance_ids': ['ak.time_tolerance.probe_limit.v1'], 'allowed_directions': ['future_only'], 'max_future_skew_ms': 30000, 'min_window_ms': None, 'max_window_ms': None}},

            "tolerances": [
                {
                    "tolerance_id": TOLERANCE,
                    "name": "probe_limit_ms",
                    "value": 30,
                    "unit": "milliseconds",
                }
            ],
            "scenarios": [
                {
                    "scenario_id": SCENARIO,
                    "tolerance_id": TOLERANCE,
                    "clock_tier": "bounded_future_skew_open_expiry",
                    "direction": "future_only",
                    "comparison": "probe <= now + tolerance, inclusive",
                    "prose_bindings": ["zh/probe.md#probe"],
                    "machine_bindings": ["schemas/probe.schema.json#/properties/instant"],
                    "boundary_cases": [
                        {
                            "case_id": "at_limit",
                            "boundary": "future",
                            "beyond_limit_ms": 0,
                            "accepted": True,
                        },
                        {
                            "case_id": "beyond_limit",
                            "boundary": "future",
                            "beyond_limit_ms": 1,
                            "accepted": False,
                        },
                    ],
                }
            ],
            "fixture": "fixtures/probe.json",
        }
    }


def fixture() -> dict:
    return {
        "source_registry": "registry/contract-registry.json#protocol_time_tolerance_registry",
        "runner": {"kind": "named_suite", "entrypoint": "ak.suite.protocol.time_tolerance.v1"},
        "cases": [
            {
                "case_id": "at_limit",
                "scenario_id": SCENARIO,
                "boundary": "future",
                "offset_ms": 30,
                "expected": {"accepted": True},
            },
            {
                "case_id": "beyond_limit",
                "scenario_id": SCENARIO,
                "boundary": "future",
                "offset_ms": 31,
                "expected": {"accepted": False},
            },
        ],
    }


class ProtocolTimeToleranceClosureTest(unittest.TestCase):
    def run_gate(self, data: dict | None = None, kat: dict | None = None, prose: str | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "artifacts"
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "fixtures").mkdir()
            (artifacts / "schemas").mkdir()
            (root / "zh").mkdir()
            (artifacts / "registry" / "contract-registry.json").write_text(
                json.dumps(data or catalog()), encoding="utf-8", newline="\n"
            )
            (artifacts / "fixtures" / "probe.json").write_text(
                json.dumps(kat or fixture()), encoding="utf-8", newline="\n"
            )
            (artifacts / "schemas" / "probe.schema.json").write_text(
                json.dumps({"properties": {"instant": {"description": SCENARIO}}}),
                encoding="utf-8",
                newline="\n",
            )
            (root / "zh" / "probe.md").write_text(prose or f"# probe\n\n`{SCENARIO}`\n", encoding="utf-8", newline="\n")
            lint = Lint()
            with (
                mock.patch.object(gate, "ARTIFACTS", artifacts),
                mock.patch.object(gate, "SPEC_ROOT", root),
                mock.patch.object(gate, "CONTRACT", artifacts / "registry" / "contract-registry.json"),
                mock.patch.object(gate, "EXPECTED_TOLERANCE_NAMES", {TOLERANCE: "probe_limit_ms"}),
                mock.patch.object(
                    gate,
                    "EXPECTED_SCENARIOS",
                    {SCENARIO: (TOLERANCE, "future_only", {("future", 0, True), ("future", 1, False)})},
                ),
            ):
                gate.check_protocol_time_tolerance_closure(lint)
            return lint.errors

    def assertRed(self, errors: list[str], text: str) -> None:
        self.assertTrue(any(text in error for error in errors), errors)

    def test_complete_projection_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_changed_canonical_limit_turns_fixture_red(self) -> None:
        data = catalog()
        data["protocol_time_tolerance_registry"]["tolerances"][0]["value"] = 31
        self.assertRed(self.run_gate(data=data), "offset_ms does not project")

    def test_boundary_equality_must_be_accepted(self) -> None:
        data = catalog()
        data["protocol_time_tolerance_registry"]["scenarios"][0]["boundary_cases"][0]["accepted"] = False
        self.assertRed(self.run_gate(data=data), "true at the limit")

    def test_one_millisecond_beyond_must_be_rejected(self) -> None:
        kat = fixture()
        kat["cases"][1]["expected"]["accepted"] = True
        self.assertRed(self.run_gate(kat=kat), "boundary verdict")

    def test_missing_conjunctive_boundary_case_is_red(self) -> None:
        kat = fixture()
        kat["cases"].pop()
        self.assertRed(self.run_gate(kat=kat), "missing conjunctive boundary cases")

    def test_wrong_direction_is_red(self) -> None:
        data = catalog()
        data["protocol_time_tolerance_registry"]["scenarios"][0]["direction"] = (
            "symmetric_not_before_and_expiry"
        )
        self.assertRed(self.run_gate(data=data), "changes the canonical tolerance or direction")

    def test_scenario_set_is_closed(self) -> None:
        data = catalog()
        data["protocol_time_tolerance_registry"]["scenarios"][0]["scenario_id"] = (
            "ak.time_tolerance.renamed.v1"
        )
        self.assertRed(self.run_gate(data=data), "scenarios must be the closed protocol set")

    def test_prose_must_cite_scenario(self) -> None:
        self.assertRed(self.run_gate(prose="# probe\n"), "prose binding does not cite")

    def test_machine_binding_must_cite_scenario(self) -> None:
        data = catalog()
        data["protocol_time_tolerance_registry"]["scenarios"][0]["machine_bindings"] = [
            "schemas/probe.schema.json#/properties/missing"
        ]
        self.assertRed(self.run_gate(data=data), "machine binding does not cite")

    def test_runner_is_required(self) -> None:
        kat = fixture()
        del kat["runner"]
        self.assertRed(self.run_gate(kat=kat), "no registered runner")

    def test_artifact_runner_invokes_the_gate(self) -> None:
        source = (TEST_PROTOCOL_TIME_TOLERANCE_CLOSURE_ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("check_protocol_time_tolerance_closure(lint)", source)


# --- Suite section: test_registry_coordination_and_clock_tiers ---
"""Unit tests for canonical operation HTTP contracts, coordination relations, clock tiers, and certification tiers."""


import copy
import json
import unittest
from pathlib import Path

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint.foundation import conformance_certification_tier_errors, coordination_relation_errors, deployment_errors, operation_http_contract_errors
from tools.artifact_lint.foundation import EXPECTED_CLOCK_TIERS, EXPECTED_SCENARIOS, check_protocol_time_tolerance_closure, clock_tier_errors
from tools.pipeline.operation_http_contract import (
    ALLOWED_BODY_CLASSES,
    validate_operation_http_contract,
)
from tools.release_gate import (
    check_stable_promotion_evidence,
    validate_certification_tiers,
)


class RegistryCoordinationAndClockTiersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = json.loads(
            (ARTIFACTS / "registry" / "contract-registry.json").read_text(encoding="utf-8")
        )
        cls.profiles = json.loads(
            (ARTIFACTS / "profiles" / "conformance-profiles.json").read_text(encoding="utf-8")
        )
        cls.error_registry = json.loads(
            (ARTIFACTS / "registry" / "error-code-registry.json").read_text(encoding="utf-8")
        )
        cls.error_mapping = json.loads(
            (ARTIFACTS / "registry" / "operations-error-mapping.json").read_text(encoding="utf-8")
        )
        cls.service_kinds = json.loads(
            (ARTIFACTS / "registry" / "service-kind-registry.json").read_text(encoding="utf-8")
        )

    def test_operation_body_class_and_write_idempotency_contracts_pass_and_reject_bypass(self) -> None:
        operations = self.contract["operation_registry"]["operations"]
        self.assertEqual(operation_http_contract_errors(operations), [])
        by_id = {row["operation"]: row for row in operations}
        self.assertEqual(
            by_id["ak.peer.erasure_receipt.resource.get.v1"]["body_class"],
            "non_streaming_json",
        )
        self.assertEqual(
            by_id["ak.self.committed_event.delivery_status.resource.get.v1"]["body_class"],
            "non_streaming_json",
        )
        recover = by_id["ak.gate.account.erasure_request.command.recover.v1"]
        self.assertEqual(recover["idempotency_mechanism"], "canonical_hash")
        self.assertEqual(recover["canonical_hash_input"], "full_body")
        self.assertIs(recover["retry_safe"], True)

        for row in operations:
            validate_operation_http_contract(row)
            self.assertIn(row.get("body_class"), ALLOWED_BODY_CLASSES)

        missing_body = copy.deepcopy(by_id["ak.self.committed_event.delivery_status.resource.get.v1"])
        missing_body.pop("body_class", None)
        with self.assertRaises(ValueError):
            validate_operation_http_contract(missing_body)
        self.assertTrue(operation_http_contract_errors([missing_body]))

        none_body = copy.deepcopy(by_id["ak.peer.erasure_receipt.resource.get.v1"])
        none_body["body_class"] = "none"
        with self.assertRaises(ValueError):
            validate_operation_http_contract(none_body)
        self.assertTrue(operation_http_contract_errors([none_body]))

        contradictory_write = copy.deepcopy(recover)
        contradictory_write["idempotency_mechanism"] = "none"
        contradictory_write.pop("canonical_hash_input", None)
        contradictory_write["retry_safe"] = True
        with self.assertRaises(ValueError):
            validate_operation_http_contract(contradictory_write)
        self.assertTrue(operation_http_contract_errors([contradictory_write]))

    def test_authorized_plaintext_search_and_new_schemas_are_registered(self) -> None:
        operations = {
            row["operation"]: row
            for row in self.contract["operation_registry"]["operations"]
        }
        self.assertIn("ak.self.realm.content.read.search.v1", operations)
        search_op = operations["ak.self.realm.content.read.search.v1"]
        self.assertEqual(search_op["http"], "POST /_arkret/self/realms/{realm_id}/search")
        self.assertEqual(search_op["body_class"], "non_streaming_json")
        self.assertEqual(search_op["max_items"], 100)
        self.assertEqual(
            search_op["request_schema_ref"],
            "schemas/query.schema.json#/$defs/search_request_body",
        )
        self.assertEqual(
            search_op["response_schema_ref"],
            "schemas/query.schema.json#/$defs/search_response_body",
        )

        reasons = {
            row["code"]: row for row in self.error_registry.get("reason_codes", [])
        }
        self.assertIn("encrypted_scope_server_search_forbidden", reasons)
        reason = reasons["encrypted_scope_server_search_forbidden"]
        self.assertEqual(reason["problem_code"], "capability_denied")
        self.assertEqual(reason["response_status"], 403)
        self.assertEqual(reason["default_recovery_class"], "fail_terminal_no_retry")

        schemas = {
            row["schema"]: row
            for row in self.contract["schema_registry"]["schemas"]
        }
        self.assertIn("ak.schema.synthesis_collab_signal_plaintext.v1", schemas)
        self.assertIn("ak.schema.portable_export_archive.v1", schemas)

        self.assertEqual(
            list(deployment_errors(self.contract["operation_registry"], self.profiles)),
            [],
        )

    def test_coordination_relations_closure_and_negative_mutations(self) -> None:
        op_reg = self.contract["operation_registry"]
        relations = op_reg.get("coordination_relations")
        self.assertIsInstance(relations, list)
        self.assertGreaterEqual(len(relations), 10)
        self.assertEqual(
            coordination_relation_errors(
                op_reg,
                self.service_kinds,
                self.error_registry,
                self.error_mapping,
            ),
            [],
        )

        empty_reg = copy.deepcopy(op_reg)
        submit = "ak.peer.erasure_receipt.command.submit.v1"
        routes = [r for r in relations if submit in r["sub_operations"]]
        self.assertEqual(len(routes), 4)

        def violations(rows):
            return coordination_relation_errors(
                dict(op_reg, coordination_relations=rows), self.service_kinds,
                self.error_registry, self.error_mapping,
            )

        for route in routes:
            self.assertTrue(any("missing erasure receipt" in error for error in
                                violations([r for r in relations if r != route])))
            broken = dict(route, execution_coupling="synchronous_inline")
            self.assertTrue(any("delivery direction" in error for error in
                                violations([broken if r == route else r for r in relations])))
        for target in (submit, "ak.peer.account_status.command.submit.v1",
                       "ak.peer.account_status.read.resolve.v1"):
            echo = dict(routes[0], entry_operation=submit, sub_operations=[target],
                        relation="ak.coordination_relation.station_federation.receipt_echo.v1")
            rows = relations + [echo]
            if ".read." in target:
                rows.append(dict(routes[1], entry_operation=target,
                                 relation="ak.coordination_relation.station_federation.indirect_echo.v1"))
            self.assertTrue(any("forbidden erasure echo" in error for error in violations(rows)))

        empty_reg["coordination_relations"] = []
        self.assertTrue(
            coordination_relation_errors(
                empty_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

        extra_key_reg = copy.deepcopy(op_reg)
        extra_key_reg["coordination_relations"][0]["tcb_internal_hook"] = "/internal/introspect"
        self.assertTrue(
            coordination_relation_errors(
                extra_key_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

        wrong_service_reg = copy.deepcopy(op_reg)
        wrong_service_reg["coordination_relations"][0]["target_service_kind"] = "push_gateway"
        self.assertTrue(
            coordination_relation_errors(
                wrong_service_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

        bad_error_reg = copy.deepcopy(op_reg)
        bad_error_reg["coordination_relations"][0]["error_translations"][0][
            "downstream_error_code"
        ] = "nonexistent_error_code"
        self.assertTrue(
            coordination_relation_errors(
                bad_error_reg, self.service_kinds, self.error_registry, self.error_mapping
            )
        )

    def test_clock_tiers_close_all_113_scenarios_losslessly(self) -> None:
        time_reg = self.contract["protocol_time_tolerance_registry"]
        self.assertEqual(set(time_reg.get("clock_tiers", {})), set(EXPECTED_CLOCK_TIERS))
        self.assertEqual(len(time_reg["scenarios"]), len(EXPECTED_SCENARIOS))
        self.assertEqual(len(time_reg["scenarios"]), 113)

        lint = Lint()
        check_protocol_time_tolerance_closure(lint)
        self.assertEqual(lint.errors, [])

        tolerances = {row["tolerance_id"]: row for row in time_reg["tolerances"]}
        self.assertEqual(clock_tier_errors(time_reg, tolerances), [])

        missing_tier = copy.deepcopy(time_reg)
        missing_tier["scenarios"][0].pop("clock_tier", None)
        self.assertTrue(clock_tier_errors(missing_tier, tolerances))

        mismatched_window = copy.deepcopy(time_reg)
        burst_scenario = next(
            row
            for row in mismatched_window["scenarios"]
            if row["clock_tier"] == "subsecond_handshake_burst"
        )
        burst_scenario["clock_tier"] = "standard_single_use_proof"
        self.assertTrue(clock_tier_errors(mismatched_window, tolerances))

    def test_strand_archive_and_restore_use_strand_state_transition_payload(self) -> None:
        events = {
            row["event_kind"]: row
            for row in self.contract["event_kind_registry"]["event_kinds"]
        }
        for kind in ("ak.strand.archive", "ak.strand.restore"):
            row = events[kind]
            self.assertEqual(
                row["payload_schema_ref"],
                "schemas/event-payload.schema.json#/$defs/strand_state_transition_payload",
            )
            selectors = [
                sw["state_selector"]["field"]
                for sw in row["state_writes"]
            ]
            self.assertEqual(selectors, ["payload.strand_id", "payload.strand_id"])

    def test_certification_tiers_decouple_tier_0_from_mimi_and_sovereign_single_sig(self) -> None:
        claimable = set(
            self.profiles["implementation_profiles"]
            + self.profiles["deployment_profiles"]
            + self.profiles["hardening_profiles"]
        )
        self.assertIn("ak.profile.search.authorized_plaintext.v1", claimable)
        self.assertIn("ak.profile.synthesis_realtime_collab.v1", claimable)
        self.assertEqual(
            conformance_certification_tier_errors(self.profiles, claimable), []
        )
        errors, tier_0 = validate_certification_tiers(self.profiles)
        self.assertEqual(errors, [])
        self.assertNotIn("ak.profile.mimi_interop.v1", tier_0["profiles"])
        self.assertNotIn("ak.profile.sovereign_deployment.v1", tier_0["profiles"])
        self.assertNotIn("ak.profile.high_security_organization.v1", tier_0["profiles"])

        import base64
        from nacl.signing import SigningKey
        from tools.artifact_lint.fixtures import base58btc_encode
        from tools.generators.lib.reference_json import jcs_bytes
        from tools.release_gate import (
            CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX,
            compute_tier_0_contract_digest,
        )

        sk = SigningKey(bytes(range(1, 33)))
        did_key = "did:key:z" + base58btc_encode(b"\xed\x01" + bytes(sk.verify_key))
        vm = did_key + "#" + did_key.removeprefix("did:key:")
        passing_evidence: dict[str, object] = {
            "schema_version": "1",
            "certification_tier": "tier_0_core_interop",
            "specification_revision": "a" * 40,
            "contract_digest": compute_tier_0_contract_digest(tier_0),
            "generated_at": "2026-12-25T09:00:00.000Z",
            "runner": {
                "name": "arkret-reference-validator",
                "version": "0.1.0",
                "runner_artifact_digest": "sha256:" + "c" * 64,
            },
            "implementations": [
                {
                    "implementation_id": "impl_alpha",
                    "runner_result": "pass",
                    "artifact_digest": "sha256:" + "a" * 64,
                    "client_session_authentication": "rfc9449_dpop",
                    "passed_suites": [
                        "core_event_store",
                        "sync",
                        "state",
                        "capability",
                        "security_negative",
                    ],
                },
                {
                    "implementation_id": "impl_beta",
                    "runner_result": "pass",
                    "artifact_digest": "sha256:" + "b" * 64,
                    "client_session_authentication": "rfc9449_dpop",
                    "passed_suites": [
                        "core_event_store",
                        "sync",
                        "state",
                        "capability",
                        "security_negative",
                    ],
                },
            ],
            "issuer": {"id": did_key, "verification_method": vm},
        }
        sig = sk.sign(CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX + jcs_bytes(passing_evidence)).signature
        passing_evidence["proof"] = {
            "verification_method": vm,
            "signature": base64.urlsafe_b64encode(sig).decode("ascii").rstrip("="),
        }
        self.assertIsNone(
            check_stable_promotion_evidence(
                release_tag_override="v1.0.0",
                evidence_override=passing_evidence,
                profiles_override=self.profiles,
            )
        )

        leaked_profiles = copy.deepcopy(self.profiles)
        leaked_profiles["certification_tiers"]["tiers"]["tier_2_bridge_and_sovereign"][
            "profiles"
        ].remove("ak.profile.mimi_interop.v1")
        leaked_profiles["certification_tiers"]["tiers"]["tier_0_core_interop"][
            "profiles"
        ].append("ak.profile.mimi_interop.v1")
        self.assertIsNotNone(
            check_stable_promotion_evidence(
                release_tag_override="v1.0.0",
                evidence_override=passing_evidence,
                profiles_override=leaked_profiles,
            )
        )


# --- Suite section: test_typed_id_fixture_closure_lint ---
"""Mutation tests for the fixture -> id-kind-registry typed-ID value closure.

The prefix, id_form and payload-form closures all read
``typed_id_validation_documents``, which sweeps ``artifacts/schemas`` and
``artifacts/openapi``. A conformance fixture validates nothing, so it sat
outside every one of them, and a shipped positive vector carried a
content-addressed identifier written as ``<uuidv7>`` -- a wire form the registry
never declared and the repo's own schemas reject. Implementations align to a
vector byte for byte, so an unregistered form in a KAT is worse than a loose
regex: it freezes the wrong value into a published expectation.

Each case below reproduces one shape that failure can take and asserts the value
closure rejects it, asserts the legitimate shapes stay accepted, and holds the
negative-vector exemption path to an exact path plus an exact value so no future
value can opt out by renaming its field.
"""


import copy
import inspect
import json
import sys
import unittest
from pathlib import Path
from typing import Any

TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_ROOT))

from tools.artifact_lint import foundation as lint_artifacts
from tools.artifact_lint import runner

TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_ARTIFACTS = TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_ROOT / "spec" / "v1" / "artifacts"
FIXTURES = TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_ARTIFACTS / "fixtures"
EXEMPTIONS = lint_artifacts.FIXTURE_TYPED_ID_EXEMPTION_PATH
TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_SYNTHETIC = FIXTURES / "synthetic-fixture.json"

TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_EVENT_TOKEN = "AZwvW3iEuBDjklBhqPTd1nmetaHgvhyZPMRSw1O0Lo09"
COMMIT_TOKEN = "ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"
ZERO_SUITE_COMMIT = "ak:stream_commit:" + "A" * 44
BLAKE3_SUITE_COMMIT = "ak:stream_commit:AhNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"
BLAKE3_SUITE_SNAPSHOT = "ak:realm_snapshot:AhNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"
REGISTERED_COMMIT = f"ak:stream_commit:{COMMIT_TOKEN}"
UNREGISTERED_COMMIT = "ak:stream_commit:01964185-0400-7000-8000-00000000000a"


def _test_typed_id_fixture_closure_lint_load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class TypedIdFixtureClosureLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.real_documents = lint_artifacts.typed_id_value_documents
        self.real_load_json = lint_artifacts.load_json
        self.shipped = self.real_documents(lint_artifacts.Lint())

    def tearDown(self) -> None:
        lint_artifacts.typed_id_value_documents = self.real_documents
        lint_artifacts.load_json = self.real_load_json

    # --- helpers --------------------------------------------------------

    def _run(
        self,
        probe: Any = None,
        *,
        exemptions: dict[str, Any] | None = None,
    ) -> list[str]:
        documents = list(self.shipped)
        if probe is not None:
            documents.append((TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_SYNTHETIC, probe))
        lint_artifacts.typed_id_value_documents = lambda lint: documents
        if exemptions is not None:

            def fake_load_json(lint: Any, path: Path) -> Any:
                if path == EXEMPTIONS:
                    return exemptions
                return self.real_load_json(lint, path)

            lint_artifacts.load_json = fake_load_json
        lint = lint_artifacts.Lint()
        lint_artifacts.check_typed_id_fixture_value_closure(lint)
        return list(lint.errors)

    def _assert_rejected(self, failures: list[str], fragment: str) -> None:
        self.assertTrue(any(fragment in failure for failure in failures), failures)

    def _shipped_exemptions(self) -> dict[str, Any]:
        return copy.deepcopy(_test_typed_id_fixture_closure_lint_load(EXEMPTIONS))

    # --- committed tree -------------------------------------------------

    def test_committed_fixtures_pass(self) -> None:
        self.assertEqual(self._run(), [])

    def test_gate_runs_from_the_artifact_lint_entry_point(self) -> None:
        self.assertIs(
            runner.check_typed_id_fixture_value_closure,
            lint_artifacts.check_typed_id_fixture_value_closure,
        )
        self.assertIn(
            "check_typed_id_fixture_value_closure(lint)",
            inspect.getsource(runner.main),
        )

    # --- the regression this closure exists for --------------------------

    def test_uuid_shaped_content_addressed_value_is_rejected(self) -> None:
        self._assert_rejected(
            self._run({"cases": [{"value": UNREGISTERED_COMMIT}]}),
            f"ships ak:stream_commit value {UNREGISTERED_COMMIT!r}",
        )

    # --- carrier positions ----------------------------------------------

    def test_object_key_is_inside_the_closure(self) -> None:
        failures = self._run({UNREGISTERED_COMMIT: {"covered": True}})
        self._assert_rejected(
            failures, f"ships ak:stream_commit value {UNREGISTERED_COMMIT!r}"
        )

    def test_embedded_canonical_json_string_is_inside_the_closure(self) -> None:
        # This is the digest preimage shape: an unregistered value can hide
        # inside a preimage even after every standalone copy is corrected.
        preimage = f'ak.commit-tag-v1\nak:event:{TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_EVENT_TOKEN}\n"{UNREGISTERED_COMMIT}"'
        self._assert_rejected(
            self._run({"tag_preimage_utf8": preimage}),
            f"ships ak:stream_commit value {UNREGISTERED_COMMIT!r}",
        )

    def test_unquoted_prose_mention_is_not_a_value(self) -> None:
        self.assertEqual(
            self._run(
                {
                    "note": (
                        "Commit ids follow ak:stream_commit:<44-char-base64url>; "
                        "request a proof for ak:stream_commit:<commit>"
                    )
                }
            ),
            [],
        )

    def test_bare_prefix_without_a_payload_is_not_a_value(self) -> None:
        # A prefix with nothing after it names a prefix, not an identifier:
        # forbidden_identity_surfaces lists ak:signal: precisely to keep it
        # unminted, and a preimage description spells "ak:event:" as a
        # concatenation operand.
        self.assertEqual(
            self._run(
                {
                    "forbidden_identity_surfaces": ["ak:signal:"],
                    "description": 'dot = "ak:event:" + event_id + ":" + write_index',
                }
            ),
            [],
        )

    def test_regex_carried_inside_a_fixture_is_not_a_value(self) -> None:
        self.assertEqual(
            self._run({"schema": {"pattern": "^ak:realm:[A-Za-z0-9_-]{44}$"}}), []
        )

    # --- registered forms stay accepted -----------------------------------

    def test_registered_commit_digest_form_is_accepted(self) -> None:
        self.assertEqual(self._run({"value": REGISTERED_COMMIT}), [])

    def test_content_addressed_blob_form_is_accepted_and_uuid_blob_is_rejected(self) -> None:
        self.assertEqual(
            self._run(
                {
                    "policy_row": "ak:policy:0110c853-1d09-7044-b214-c74240110c85",
                    "content_addressed": "ak:blob:AczMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM",
                }
            ),
            [],
        )
        self._assert_rejected(
            self._run({"legacy": "ak:blob:0110c853-1d09-7044-b214-c74240110c85"}),
            "ships ak:blob value",
        )

    def test_typed_id_used_as_a_map_key_is_accepted(self) -> None:
        self.assertEqual(
            self._run({"realms": {f"ak:realm:{TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_EVENT_TOKEN}": {"epoch": 1}}}), []
        )

    # --- prefix direction --------------------------------------------------

    def test_unregistered_prefix_carrying_a_payload_is_rejected(self) -> None:
        self._assert_rejected(
            self._run({"id": "ak:not_a_registered_kind:abc"}),
            "ships unregistered typed ID prefix 'ak:not_a_registered_kind:'",
        )

    # --- the exemption registry is the only opt-out ------------------------

    def test_field_name_alone_does_not_exempt_a_negative_value(self) -> None:
        self._assert_rejected(
            self._run(
                {
                    "negative_cases": [{"invalid_commit_id": UNREGISTERED_COMMIT}],
                    "reject_cases": [{"value": UNREGISTERED_COMMIT}],
                }
            ),
            f"ships ak:stream_commit value {UNREGISTERED_COMMIT!r}",
        )

    def test_exemption_is_pinned_to_the_exact_value(self) -> None:
        exemptions = self._shipped_exemptions()
        for entry in exemptions["entries"]:
            if entry["pointer"].startswith("cursor-negative-fixture.json#"):
                entry["value"] = "ak:cursor:some-other-token"
        failures = self._run(exemptions=exemptions)
        self._assert_rejected(failures, "ships ak:cursor value 'ak:cursor:!!!not-base64url!!!'")
        self._assert_rejected(failures, "stale fixture typed ID exemption")

    def test_exemption_is_pinned_to_the_exact_path(self) -> None:
        exemptions = self._shipped_exemptions()
        for entry in exemptions["entries"]:
            if entry["pointer"].startswith("cursor-negative-fixture.json#"):
                entry["pointer"] = "cursor-negative-fixture.json#/vectors/0/cases/0/input_cursor"
        failures = self._run(exemptions=exemptions)
        self._assert_rejected(failures, "ships ak:cursor value 'ak:cursor:!!!not-base64url!!!'")

    def test_exemption_with_an_unknown_category_is_rejected(self) -> None:
        exemptions = self._shipped_exemptions()
        exemptions["entries"][0]["category"] = "looks_fine_to_me"
        self._assert_rejected(
            self._run(exemptions=exemptions), "unknown category 'looks_fine_to_me'"
        )

    def test_exemption_without_a_reason_is_rejected(self) -> None:
        exemptions = self._shipped_exemptions()
        exemptions["entries"][0]["reason"] = "   "
        self._assert_rejected(
            self._run(exemptions=exemptions), "reason must be a non-empty string"
        )

    def test_exemption_naming_a_file_that_is_not_a_fixture_is_rejected(self) -> None:
        exemptions = self._shipped_exemptions()
        exemptions["entries"][0]["pointer"] = "not-a-fixture.json#/cases/0/value"
        self._assert_rejected(
            self._run(exemptions=exemptions), "names a file that is not a shipped fixture"
        )

    def test_exemption_with_an_unknown_position_is_rejected(self) -> None:
        exemptions = self._shipped_exemptions()
        exemptions["entries"][0]["position"] = "somewhere"
        self._assert_rejected(self._run(exemptions=exemptions), "position must be one of")

    def test_duplicate_exemption_is_rejected(self) -> None:
        exemptions = self._shipped_exemptions()
        exemptions["entries"].append(copy.deepcopy(exemptions["entries"][0]))
        self._assert_rejected(self._run(exemptions=exemptions), "duplicate exemption for")

    def test_stale_exemption_is_rejected(self) -> None:
        exemptions = self._shipped_exemptions()
        exemptions["entries"].append(
            {
                "pointer": "encoding-fixture.json#/vectors/0/nothing_here",
                "position": "value",
                "value": UNREGISTERED_COMMIT,
                "category": "deliberate_negative_vector",
                "reason": "n/a",
            }
        )
        self._assert_rejected(self._run(exemptions=exemptions), "stale fixture typed ID exemption")

    def test_every_shipped_exemption_is_still_needed(self) -> None:
        # A registered exemption that no longer matches a failing occurrence is
        # reported as stale by the committed-tree run, so the shipped registry
        # carries no dead rows.
        registry = _test_typed_id_fixture_closure_lint_load(EXEMPTIONS)
        self.assertTrue(registry["entries"])
        self.assertEqual(self._run(), [])

    # --- occurrence extraction --------------------------------------------

    def test_value_occurrence_rows(self) -> None:
        rows = lint_artifacts.typed_id_fixture_value_rows(
            {
                "a": UNREGISTERED_COMMIT,
                "b": [f'ctx\nak:event:{TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_EVENT_TOKEN}\n"{REGISTERED_COMMIT}"'],
                UNREGISTERED_COMMIT: 1,
                "c": "ak:stream_commit:",
            }
        )
        self.assertEqual(
            [(pointer, position, segment) for pointer, position, segment, _p, _v in rows],
            [
                ("/a", "value", "stream_commit"),
                ("/b/0", "embedded_json_string", "stream_commit"),
                (f"/{UNREGISTERED_COMMIT}", "object_key", "stream_commit"),
            ],
        )

    def test_registered_value_forms_read_the_registry_and_the_carrier_sweep(self) -> None:
        lint = lint_artifacts.Lint()
        path = TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_ARTIFACTS / "registry" / "id-kind-registry.json"
        registry = lint_artifacts.load_json(lint, path)
        forms = lint_artifacts.registered_typed_id_value_forms(lint, registry, path)
        self.assertEqual(list(lint.errors), [])
        self.assertIn(lint_artifacts.EVENT_TOKEN_PAYLOAD_REGEX, forms["event"])
        self.assertIn(lint_artifacts.PRODUCER_UUID_PAYLOAD_REGEX, forms["policy"])
        self.assertNotIn("blob_record", forms)
        self.assertIn("[A-Za-z0-9_-]{44}", forms["blob"])
        self.assertTrue(
            lint_artifacts.payload_matches_registered_form(TEST_TYPED_ID_FIXTURE_CLOSURE_LINT_EVENT_TOKEN, forms["event"])
        )
        self.assertFalse(
            lint_artifacts.payload_matches_registered_form(
                "01964185-0400-7000-8000-00000000000a", forms["stream_commit"]
            )
        )

    # --- positive content addresses carry a registered suite byte ---------

    def test_positive_zero_suite_stream_commit_is_rejected(self) -> None:
        self._assert_rejected(
            self._run(
                {"schema_validation_cases": [{"expect_valid": True, "instance": {"stream_commit_ref": ZERO_SUITE_COMMIT}}]}
            ),
            "digest-suite code 0x00 is not an active row",
        )

    def test_negative_case_zero_suite_stream_commit_stays_out_of_scope(self) -> None:
        for marker in ({"expect_valid": False}, {"semantic_outcome": "reject"}, {"expected_result": "reject_signature_invalid"}):
            with self.subTest(marker=marker):
                self.assertEqual(
                    self._run({"cases": [{**marker, "instance": {"stream_commit_ref": ZERO_SUITE_COMMIT}}]}),
                    [],
                )

    def test_stream_commit_is_pinned_to_the_fixed_v1_suite(self) -> None:
        self._assert_rejected(
            self._run({"value": BLAKE3_SUITE_COMMIT}),
            "this identity is fixed to suite 0x01",
        )

    def test_other_content_address_accepts_any_active_suite(self) -> None:
        self.assertEqual(self._run({"value": BLAKE3_SUITE_SNAPSHOT}), [])


# --- Suite section: test_typed_id_payload_form_lint ---
"""Mutation tests for the typed-ID payload-form closure.

The first two typed-ID closures bind the wire prefix and the id_form direction.
Neither one looked at how tight the payload actually is, so a carrier that was
neither canonical nor inverted still shipped: a bare prefix anchor, a character
class missing the canonical alphabet, a class wide enough to admit unregistered
text, or a length the registry never declared. Each case below reproduces one of
those shapes and asserts the gate rejects it, plus asserts the gate really runs
from the artifact-lint entry point.

The special-form half of the closure is held to the same standard. Every
``special_forms`` row registers ``payload_pattern``, the value space of
everything after its ``ak:<kind>:`` prefix, so an opaque payload can no longer
pick its own alphabet: a carrier may be narrower than the registered space for
one field, but a carrier that admits an octet the registry rejects fails here.
"""


import copy
import inspect
import sys
import unittest
from pathlib import Path
from typing import Any

TEST_TYPED_ID_PAYLOAD_FORM_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_TYPED_ID_PAYLOAD_FORM_LINT_ROOT))

from tools.artifact_lint import foundation as lint_artifacts
from tools.artifact_lint import runner

TEST_TYPED_ID_PAYLOAD_FORM_LINT_ARTIFACTS = TEST_TYPED_ID_PAYLOAD_FORM_LINT_ROOT / "spec" / "v1" / "artifacts"
TEST_TYPED_ID_PAYLOAD_FORM_LINT_REGISTRY = TEST_TYPED_ID_PAYLOAD_FORM_LINT_ARTIFACTS / "registry" / "id-kind-registry.json"
PROBE = TEST_TYPED_ID_PAYLOAD_FORM_LINT_ARTIFACTS / "schemas" / "payload-form-probe.schema.json"

TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN = lint_artifacts.EVENT_TOKEN_PAYLOAD_REGEX
TEST_TYPED_ID_PAYLOAD_FORM_LINT_PRODUCER_UUIDV7 = lint_artifacts.PRODUCER_UUID_PAYLOAD_REGEX


class TypedIdPayloadFormLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.real_documents = lint_artifacts.typed_id_validation_documents
        self.shipped = self.real_documents(lint_artifacts.Lint())

    def tearDown(self) -> None:
        lint_artifacts.typed_id_validation_documents = self.real_documents

    # --- helpers --------------------------------------------------------

    def _run(self, probe: dict[str, Any] | None = None) -> list[str]:
        documents = list(self.shipped)
        if probe is not None:
            documents.append((PROBE, probe))
        lint_artifacts.typed_id_validation_documents = lambda lint: documents
        lint = lint_artifacts.Lint()
        lint_artifacts.check_typed_id_payload_form_closure(lint)
        return list(lint.errors)

    def _pattern(self, pattern: str) -> list[str]:
        return self._run({"type": "string", "pattern": pattern})

    def _assert_rejected(self, failures: list[str], fragment: str) -> None:
        self.assertTrue(
            any(fragment in failure for failure in failures), failures
        )

    def _shipped_registry(self) -> dict[str, Any]:
        lint = lint_artifacts.Lint()
        registry = lint_artifacts.load_json(lint, TEST_TYPED_ID_PAYLOAD_FORM_LINT_REGISTRY)
        self.assertEqual(list(lint.errors), [])
        return copy.deepcopy(registry)

    def _special_row(self, registry: dict[str, Any], kind: str) -> dict[str, Any]:
        for row in registry["special_forms"]:
            if row.get("kind") == kind:
                return row
        raise AssertionError(f"{kind} is not a registered special form")

    def _contract_failures(self, registry: dict[str, Any]) -> list[str]:
        lint = lint_artifacts.Lint()
        lint_artifacts.registry_special_form_payload_contracts(lint, registry, TEST_TYPED_ID_PAYLOAD_FORM_LINT_REGISTRY)
        return list(lint.errors)

    # --- committed tree -------------------------------------------------

    def test_committed_artifacts_pass(self) -> None:
        self.assertEqual(self._run(), [])

    def test_gate_runs_from_the_artifact_lint_entry_point(self) -> None:
        self.assertIs(
            runner.check_typed_id_payload_form_closure,
            lint_artifacts.check_typed_id_payload_form_closure,
        )
        source = inspect.getsource(runner.main)
        self.assertIn("check_typed_id_payload_form_closure(lint)", source)

    # --- bare prefix anchors --------------------------------------------

    def test_bare_prefix_anchor_on_an_id_kind_is_rejected(self) -> None:
        self._assert_rejected(
            self._pattern("^ak:event:"),
            "validates ak:event with an unterminated payload",
        )

    def test_bare_prefix_anchor_on_a_special_form_is_rejected(self) -> None:
        self._assert_rejected(
            self._pattern("^ak:cursor:"),
            "validates ak:cursor with an unterminated payload",
        )

    def test_unterminated_special_form_branch_is_rejected(self) -> None:
        # The digest suite is pinned but the digest segment is not terminated,
        # so every trailing byte is still accepted.
        self._assert_rejected(
            self._pattern(r"^ak:mls:default:"),
            "validates ak:mls with an unterminated payload",
        )

    # --- character class defects ----------------------------------------

    def test_payload_missing_the_canonical_alphabet_is_rejected(self) -> None:
        # Lowercase hex plus hyphen cannot spell a canonical Event token, so the
        # carrier rejects 100% of valid values instead of merely widening them.
        self._assert_rejected(
            self._pattern("^ak:event:[0-9a-f-]+:[0-9]+$"),
            "wider than or disjoint from the registered wire form",
        )

    def test_payload_wider_than_the_producer_uuid_is_rejected(self) -> None:
        self._assert_rejected(
            self._pattern("^ak:applet:[0-9a-f-]+$"),
            "validates ak:applet with payload",
        )

    def test_special_form_payload_losing_a_registered_segment_is_rejected(self) -> None:
        # ak:blob: is registered as the two-segment digest form, so a single
        # flat character class collapses the suite and digest segments.
        self._assert_rejected(
            self._pattern("^ak:mls:[A-Za-z0-9._-]+$"),
            "validates ak:mls with payload",
        )

    def test_content_addressed_kind_written_as_a_uuid_is_rejected(self) -> None:
        self._assert_rejected(
            self._pattern(f"^ak:signer_evidence:{TEST_TYPED_ID_PAYLOAD_FORM_LINT_PRODUCER_UUIDV7}$"),
            "validates ak:signer_evidence with payload",
        )

    # --- length defects --------------------------------------------------

    def test_payload_length_the_registry_never_declared_is_rejected(self) -> None:
        self._assert_rejected(
            self._pattern("^ak:request:[0-9a-f-]{36}$"),
            "validates ak:request with payload",
        )

    def test_truncated_event_token_length_is_rejected(self) -> None:
        self._assert_rejected(
            self._pattern("^ak:realm:[A-Za-z0-9_-]{43}$"),
            "validates ak:realm with payload",
        )

    # --- carrier positions ----------------------------------------------

    def test_pattern_properties_key_is_inside_the_closure(self) -> None:
        failures = self._run(
            {
                "type": "object",
                "patternProperties": {"^ak:realm:[0-9a-f-]+$": {"type": "object"}},
            }
        )
        self._assert_rejected(failures, "validates ak:realm with payload")
        self._assert_rejected(failures, "patternProperties[^ak:realm:[0-9a-f-]+$]")

    def test_pattern_properties_key_is_inside_the_prefix_closure(self) -> None:
        # The prefix closure reads the same carrier sweep, so an unregistered
        # prefix cannot hide in an object key either.
        documents = list(self.shipped) + [
            (
                PROBE,
                {
                    "type": "object",
                    "patternProperties": {
                        f"^ak:evt:{TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN}$": {"type": "object"}
                    },
                },
            )
        ]
        lint_artifacts.typed_id_validation_documents = lambda lint: documents
        lint = lint_artifacts.Lint()
        lint_artifacts.check_typed_id_prefix_registry_closure(lint)
        self._assert_rejected(
            list(lint.errors), "accepts unregistered typed ID prefix 'ak:evt:'"
        )

    def test_one_polluted_union_branch_is_rejected_alone(self) -> None:
        failures = self._pattern(
            f"^(ak:(realm|space):{TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN}|ak:strand:[0-9a-f-]+)$"
        )
        self._assert_rejected(failures, "validates ak:strand with payload")
        self.assertFalse(
            any("ak:realm with payload" in failure for failure in failures), failures
        )
        self.assertFalse(
            any("ak:space with payload" in failure for failure in failures), failures
        )

    # --- canonical carriers stay accepted --------------------------------

    def test_canonical_composite_event_position_is_accepted(self) -> None:
        self.assertEqual(self._pattern(f"^ak:event:{TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN}:[0-9]+$"), [])

    def test_canonical_blob_form_is_accepted_and_uuid_blob_is_rejected(self) -> None:
        self.assertEqual(self._pattern(f"^ak:blob:{TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN}$"), [])
        self._assert_rejected(
            self._pattern(f"^ak:blob:{TEST_TYPED_ID_PAYLOAD_FORM_LINT_PRODUCER_UUIDV7}$"),
            "validates ak:blob with payload",
        )

    # --- registry is the single source ------------------------------------

    def test_canonical_payload_regexes_are_read_from_the_registry(self) -> None:
        lint = lint_artifacts.Lint()
        path = TEST_TYPED_ID_PAYLOAD_FORM_LINT_ARTIFACTS / "registry" / "id-kind-registry.json"
        registry = lint_artifacts.load_json(lint, path)
        self.assertEqual(
            lint_artifacts.registry_canonical_payload_regex(lint, registry, path),
            {
                "event_derived": TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN,
                "suite_tagged_full_digest": TEST_TYPED_ID_PAYLOAD_FORM_LINT_EVENT_TOKEN,
                "producer_allocated": TEST_TYPED_ID_PAYLOAD_FORM_LINT_PRODUCER_UUIDV7,
                "issuer_allocated": TEST_TYPED_ID_PAYLOAD_FORM_LINT_PRODUCER_UUIDV7,
            },
        )
        self.assertEqual(list(lint.errors), [])

    def test_registry_payload_regex_drift_is_rejected(self) -> None:
        lint = lint_artifacts.Lint()
        path = TEST_TYPED_ID_PAYLOAD_FORM_LINT_ARTIFACTS / "registry" / "id-kind-registry.json"
        registry = dict(lint_artifacts.load_json(lint, path))
        registry["event_token_pattern"] = "^[0-9a-f-]{44}$"
        lint_artifacts.registry_canonical_payload_regex(lint, registry, path)
        self._assert_rejected(list(lint.errors), "MUST stay one value")

    # --- payload segment counting ----------------------------------------

    def test_segment_count_ignores_colons_that_cannot_separate(self) -> None:
        self.assertEqual(lint_artifacts.regex_payload_segments("[A-Za-z0-9._:-]+"), 1)
        self.assertEqual(
            lint_artifacts.regex_payload_segments("(?:sha256|blake3):[0-9a-f]{64}"), 2
        )
        self.assertEqual(
            lint_artifacts.regex_payload_segments(r"[a-z0-9]+:[^\s/?#]+"), 2
        )

    # --- registered special-form alphabets -------------------------------

    def test_special_form_payload_wider_than_the_registered_alphabet_is_rejected(
        self,
    ) -> None:
        # '.' admits spaces, control bytes, ':' and every Unicode code point the
        # registered base64url cursor token never had.
        self._assert_rejected(
            self._pattern("^ak:cursor:.+$"), "validates ak:cursor with payload"
        )

    def test_special_form_payload_admitting_one_extra_character_is_rejected(
        self,
    ) -> None:
        self._assert_rejected(
            self._pattern("^ak:cursor:[A-Za-z0-9_:-]+$"),
            "validates ak:cursor with payload",
        )

    def test_special_form_payload_disjoint_from_the_registered_alphabet_is_rejected(
        self,
    ) -> None:
        # A percent-encoded token is not a base64url token; '%' is registered for
        # no cursor value at all.
        self._assert_rejected(
            self._pattern("^ak:cursor:(?:%[0-9A-Fa-f]{2})+$"),
            "validates ak:cursor with payload",
        )

    def test_correct_segment_count_with_the_wrong_alphabet_is_rejected(self) -> None:
        # Two ':' segments is exactly what ak:mls: declares, so the segment rule
        # alone accepted this; only the registered alphabet rejects it.
        payload = "[a-z0-9_]+:.+"
        self.assertEqual(
            lint_artifacts.regex_payload_segments(payload),
            lint_artifacts.wire_form_payload_segments("<profile>:<profile_id>"),
        )
        self._assert_rejected(
            self._pattern(f"^ak:mls:{payload}$"), "validates ak:mls with payload"
        )

    def test_special_form_payload_narrower_than_the_registry_is_accepted(self) -> None:
        # A frame may bound a cursor and a DTO may pin one digest suite; neither
        # admits anything the registry rejects.
        self.assertEqual(self._pattern("^ak:cursor:[A-Za-z0-9_-]{1,2028}$"), [])
        self.assertEqual(self._pattern("^ak:blob:[A-Za-z0-9_-]{44}$"), [])
        self.assertEqual(self._pattern("^ak:mls:[a-z0-9_]+:[A-Za-z0-9._:-]+$"), [])

    # --- registry declares the alphabet -----------------------------------

    def test_every_special_form_registers_a_payload_pattern(self) -> None:
        registry = self._shipped_registry()
        lint = lint_artifacts.Lint()
        contracts = lint_artifacts.registry_special_form_payload_contracts(
            lint, registry, TEST_TYPED_ID_PAYLOAD_FORM_LINT_REGISTRY
        )
        self.assertEqual(list(lint.errors), [])
        self.assertEqual(
            sorted(contracts),
            sorted(row["kind"] for row in registry["special_forms"]),
        )

    def test_special_form_without_a_payload_pattern_is_rejected(self) -> None:
        registry = self._shipped_registry()
        del self._special_row(registry, "cursor")["payload_pattern"]
        self._assert_rejected(
            self._contract_failures(registry),
            "special_forms[cursor] must declare payload_pattern",
        )

    def test_payload_pattern_losing_a_wire_form_segment_is_rejected(self) -> None:
        registry = self._shipped_registry()
        self._special_row(registry, "mls")["payload_pattern"] = "[A-Za-z0-9_-]+"
        self._assert_rejected(
            self._contract_failures(registry),
            "carries fewer ':' segments than wire_form",
        )

    def test_digest_suite_payload_pattern_drift_is_rejected(self) -> None:
        registry = self._shipped_registry()
        blob_row = self._special_row(registry, "blob")
        blob_row["wire_form"] = "ak:blob:<digest-suite>:<digest>"
        blob_row["payload_pattern"] = "sha256:[0-9a-f]{64}"
        self._assert_rejected(
            self._contract_failures(registry),
            "MUST spell the active suites registered in digest-suite-registry.json",
        )

    def test_blob_uses_suite_tagged_44_char_base64url_value_space(self) -> None:
        registry = self._shipped_registry()
        row = self._special_row(registry, "blob")
        self.assertEqual(row["wire_form"], "ak:blob:<44-char-base64url-no-pad>")
        self.assertEqual(row["payload_pattern"], "[A-Za-z0-9_-]{44}")

    # --- payload alphabet reading ------------------------------------------

    def test_payload_charset_containment(self) -> None:
        charset = lint_artifacts.regex_payload_charset
        contains = lint_artifacts.payload_charset_contains
        base64url = charset("[A-Za-z0-9_-]+")
        self.assertTrue(contains(base64url, charset("[A-Za-z0-9_-]{1,2028}")))
        self.assertFalse(contains(base64url, charset(".+")))
        self.assertFalse(contains(base64url, charset("[A-Za-z0-9_:-]+")))
        # Group syntax, alternation bars, quantifiers and anchors are structure,
        # not content, so they contribute no characters.
        self.assertTrue(
            contains(
                charset("(?:sha256|blake3):[0-9a-f]{64}"),
                charset("sha256:[0-9a-f]{64}"),
            )
        )
        # A negated class stays exact instead of collapsing to "anything".
        self.assertTrue(contains(charset(r"[^\s/?#]+"), charset("[a-z0-9]+")))
        self.assertFalse(contains(charset("[a-z0-9]+"), charset(r"[^\s/?#]+")))

    def test_wire_form_segment_count_ignores_placeholder_text(self) -> None:
        self.assertEqual(
            lint_artifacts.wire_form_payload_segments("<digest-suite>:<digest>"), 2
        )
        self.assertEqual(
            lint_artifacts.wire_form_payload_segments("<profile>:<profile_id>"),
            2,
        )
        self.assertEqual(lint_artifacts.wire_form_payload_segments("<base64url>"), 1)


# --- Suite section: test_typed_id_prefix_closure_lint ---
"""Mutation tests for the schema -> id-kind-registry typed-ID prefix closure.

The registry direction has always been checked: a registered kind must have a
matching schema regex. Nothing checked the other direction, so a schema could
mint a typed prefix that no registry row declares while the wire contract says
an unregistered ``ak:<kind>:`` MUST fail closed. Each case below corrupts an
artifact the way that failure actually looks and asserts the gate rejects it.
"""


import copy
import inspect
import json
import sys
import unittest
from pathlib import Path

TEST_TYPED_ID_PREFIX_CLOSURE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_TYPED_ID_PREFIX_CLOSURE_LINT_ROOT))

from tools.artifact_lint import foundation as lint_artifacts
from tools.artifact_lint import runner

TEST_TYPED_ID_PREFIX_CLOSURE_LINT_ARTIFACTS = TEST_TYPED_ID_PREFIX_CLOSURE_LINT_ROOT / "spec" / "v1" / "artifacts"
ID_KIND_REGISTRY = TEST_TYPED_ID_PREFIX_CLOSURE_LINT_ARTIFACTS / "registry" / "id-kind-registry.json"
TEST_TYPED_ID_PREFIX_CLOSURE_LINT_SYNTHETIC = TEST_TYPED_ID_PREFIX_CLOSURE_LINT_ARTIFACTS / "schemas" / "synthetic.schema.json"


def _test_typed_id_prefix_closure_lint_load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def pattern_carriers(*patterns: str) -> list[tuple[Path, str, str, set[str]]]:
    """Build carrier rows through the real regex expander."""
    rows: list[tuple[Path, str, str, set[str]]] = []
    for index, pattern in enumerate(patterns):
        found: set[str] = set()
        for text, _complete in lint_artifacts.regex_literal_branches(pattern):
            found |= lint_artifacts.literal_typed_id_prefixes(text)
        rows.append((TEST_TYPED_ID_PREFIX_CLOSURE_LINT_SYNTHETIC, f"$.$defs.case_{index}.pattern", pattern, found))
    return rows


class TypedIdPrefixClosureLintTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _test_typed_id_prefix_closure_lint_load(ID_KIND_REGISTRY)
        self.real_load_json = lint_artifacts.load_json
        self.real_carriers = lint_artifacts.schema_typed_id_prefix_carriers

    def tearDown(self) -> None:
        lint_artifacts.load_json = self.real_load_json
        lint_artifacts.schema_typed_id_prefix_carriers = self.real_carriers

    def _run(self, registry: object, carriers: object | None) -> list[str]:
        def fake_load_json(lint: object, path: Path) -> object:
            if path == ID_KIND_REGISTRY:
                return registry
            return self.real_load_json(lint, path)

        lint_artifacts.load_json = fake_load_json
        if carriers is not None:
            lint_artifacts.schema_typed_id_prefix_carriers = lambda lint: carriers
        lint = lint_artifacts.Lint()
        lint_artifacts.check_typed_id_prefix_registry_closure(lint)
        return list(lint.errors)

    def _mutate(self) -> dict:
        return copy.deepcopy(self.registry)

    # --- committed tree -------------------------------------------------

    def test_committed_artifacts_pass(self) -> None:
        self.assertEqual(self._run(self.registry, None), [])

    def test_gate_runs_from_the_artifact_lint_entry_point(self) -> None:
        self.assertIs(
            runner.check_typed_id_prefix_registry_closure,
            lint_artifacts.check_typed_id_prefix_registry_closure,
        )
        self.assertIn(
            "check_typed_id_prefix_registry_closure(lint)",
            inspect.getsource(runner.main),
        )

    # --- schema-side mutations -----------------------------------------

    def test_unknown_snake_prefix_is_rejected(self) -> None:
        failures = self._run(
            self.registry,
            pattern_carriers("^ak:organization_registration_challenges:[0-9a-f]{64}$"),
        )
        self.assertTrue(
            any(
                "ak:organization_registration_challenges:" in failure for failure in failures
            ),
            failures,
        )

    def test_unknown_kebab_prefix_is_rejected(self) -> None:
        failures = self._run(
            self.registry,
            pattern_carriers("^ak:organization-registration-challenge:[0-9a-f]{64}$"),
        )
        self.assertTrue(
            any(
                "ak:organization-registration-challenge:" in failure for failure in failures
            ),
            failures,
        )

    def test_spelling_drift_inside_a_registered_family_is_rejected(self) -> None:
        failures = self._run(
            self.registry,
            pattern_carriers("^ak:organization_registration_reciept:[0-9a-f]{64}$"),
        )
        self.assertTrue(
            any("ak:organization_registration_reciept:" in failure for failure in failures),
            failures,
        )

    def test_grouped_regex_branch_is_expanded(self) -> None:
        failures = self._run(
            self.registry,
            pattern_carriers("^ak:(message|not_a_registered_kind):[A-Za-z0-9_-]{44}$"),
        )
        self.assertTrue(
            any("ak:not_a_registered_kind:" in failure for failure in failures), failures
        )
        self.assertFalse(any("ak:message:" in failure for failure in failures), failures)

    def test_union_pattern_with_only_registered_branches_passes(self) -> None:
        self.assertEqual(
            self._run(
                self.registry,
                pattern_carriers(
                    "^((?:ak:(message|strand):[A-Za-z0-9_-]{44}"
                    "|ak:(blob):[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}"
                    "-[89ab][0-9a-f]{3}-[0-9a-f]{12})|ak:blob:[A-Za-z0-9_-]{44})$"
                ),
            ),
            [],
        )

    def test_registered_special_form_segment_is_recognized(self) -> None:
        self.assertEqual(
            self._run(
                self.registry,
                pattern_carriers(
                    "^ak:endpoint_bundle:[A-Za-z0-9_-]{44}$"
                ),
            ),
            [],
        )

    def test_open_kind_segment_declares_no_literal_prefix(self) -> None:
        self.assertEqual(
            self._run(self.registry, pattern_carriers("^ak:[a-z][a-z0-9_]*:[A-Za-z0-9._:-]+$")),
            [],
        )

    def test_const_carrier_is_swept(self) -> None:
        carriers = lint_artifacts.typed_id_prefix_carriers_in_document(
            TEST_TYPED_ID_PREFIX_CLOSURE_LINT_SYNTHETIC, {"$defs": {"row": {"const": "ak:not_a_registered_kind:abc"}}}
        )
        failures = self._run(self.registry, carriers)
        self.assertTrue(
            any("ak:not_a_registered_kind:" in failure for failure in failures), failures
        )

    def test_enum_carrier_is_swept(self) -> None:
        carriers = lint_artifacts.typed_id_prefix_carriers_in_document(
            TEST_TYPED_ID_PREFIX_CLOSURE_LINT_SYNTHETIC,
            {"$defs": {"row": {"enum": ["ak:cursor:abc", "ak:not_a_registered_kind:abc"]}}},
        )
        failures = self._run(self.registry, carriers)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn(
            "unregistered typed ID prefix 'ak:not_a_registered_kind:'", failures[0]
        )

    def test_shape_reused_through_a_local_ref_is_swept_at_its_definition(self) -> None:
        document = {
            "$defs": {
                "shared_id": {
                    "type": "string",
                    "pattern": "^ak:not_a_registered_kind:[0-9a-f]{64}$",
                }
            },
            "properties": {"target_id": {"$ref": "#/$defs/shared_id"}},
        }
        carriers = lint_artifacts.typed_id_prefix_carriers_in_document(TEST_TYPED_ID_PREFIX_CLOSURE_LINT_SYNTHETIC, document)
        self.assertEqual(len(carriers), 1)
        failures = self._run(self.registry, carriers)
        self.assertTrue(
            any("ak:not_a_registered_kind:" in failure for failure in failures), failures
        )

    # --- registry-side mutations ---------------------------------------

    def test_wire_segment_differing_from_kind_is_rejected(self) -> None:
        registry = self._mutate()
        registry["special_forms"][0]["wire_form"] = registry["special_forms"][0][
            "wire_form"
        ].replace("ak:", "ak:not-the-kind-", 1)
        failures = self._run(registry, [])
        self.assertTrue(
            any("MUST equal its snake_case kind verbatim" in failure for failure in failures),
            failures,
        )

    def test_a_wire_segment_rationale_no_longer_buys_an_exception(self) -> None:
        registry = self._mutate()
        registry["special_forms"][0]["wire_segment_rationale"] = "historical spelling"
        failures = self._run(registry, [])
        self.assertTrue(
            any("no longer admit spelling exceptions" in failure for failure in failures),
            failures,
        )

    def test_unparsable_wire_form_is_rejected(self) -> None:
        registry = self._mutate()
        registry["special_forms"][0]["wire_form"] = "cursor:<base64url>"
        failures = self._run(registry, [])
        self.assertTrue(
            any("does not start with a parsable" in failure for failure in failures), failures
        )

    def test_two_kinds_claiming_one_prefix_are_rejected(self) -> None:
        registry = self._mutate()
        registry["special_forms"].append(
            {
                "kind": "cursor_shadow",
                "wire_form": "ak:cursor:<base64url>",
                "status": "active",
                "storage_recommendation": "n/a",
                "description": "n/a",
            }
        )
        failures = self._run(registry, [])
        self.assertTrue(
            any("MUST resolve to exactly one registered kind" in failure for failure in failures),
            failures,
        )

    def test_organization_special_forms_are_registered(self) -> None:
        prefixes, errors = lint_artifacts.registered_typed_id_wire_prefixes(self.registry)
        self.assertEqual(errors, [])
        self.assertEqual(
            prefixes.get("ak:organization_registration_challenge:"),
            "organization_registration_challenge",
        )
        self.assertEqual(
            prefixes.get("ak:organization_registration_receipt:"),
            "organization_registration_receipt",
        )
        self.assertNotIn("ak:service-registration:", prefixes)


class RegistryMetaSchemasDeclarativeTest(unittest.TestCase):
    def test_all_37_registries_and_profiles_pass_declarative_meta_schemas(self) -> None:
        from tools.artifact_lint.registry_meta_schemas import (
            REGISTRY_META_SCHEMA_BINDINGS,
            check_registry_meta_schemas,
        )

        self.assertEqual(len(REGISTRY_META_SCHEMA_BINDINGS), 37)
        lint = Lint()
        check_registry_meta_schemas(lint)
        self.assertEqual(lint.errors, [])

    def test_declarative_meta_schema_and_http_contract_reject_negative_mutations(self) -> None:
        from tools.artifact_lint.registry_meta_schemas import (
            check_registry_meta_schemas,
            validate_registry_document,
        )
        from tools.pipeline.operation_http_contract import operation_row_http_contract_errors
        from tools.tests.helpers import in_memory_artifact_mutation

        contract_path = ARTIFACTS / "registry" / "contract-registry.json"
        contract = json.loads(contract_path.read_text(encoding="utf-8"))

        # 1. Invalid body_class="none"
        bad_body = copy.deepcopy(contract)
        bad_body["operation_registry"]["operations"][0]["body_class"] = "none"
        self.assertTrue(validate_registry_document("registry/contract-registry.json", bad_body))
        lint = Lint()
        with in_memory_artifact_mutation(documents={contract_path: bad_body}):
            check_registry_meta_schemas(lint)
        self.assertTrue(any("body_class" in e for e in lint.errors), lint.errors)

        # 2. Unknown registry property ("retrySafe") rejected by additionalProperties: false
        unknown_prop = copy.deepcopy(contract)
        unknown_prop["operation_registry"]["operations"][0]["retrySafe"] = True
        self.assertTrue(validate_registry_document("registry/contract-registry.json", unknown_prop))

        # 3. Read operation carrying write-idempotency field ("retry_safe")
        read_with_retry = copy.deepcopy(contract)
        read_row = next(
            row
            for row in read_with_retry["operation_registry"]["operations"]
            if ".read." in row["operation"]
        )
        read_row["retry_safe"] = True
        self.assertTrue(validate_registry_document("registry/contract-registry.json", read_with_retry))
        self.assertTrue(operation_row_http_contract_errors(read_row))

        # 4. Write operation combining idempotency_mechanism="none" with retry_safe=True
        contradictory = copy.deepcopy(contract)
        write_row = next(
            row
            for row in contradictory["operation_registry"]["operations"]
            if ".command." in row["operation"]
        )
        write_row["idempotency_mechanism"] = "none"
        write_row.pop("canonical_hash_input", None)
        write_row["retry_safe"] = True
        self.assertTrue(validate_registry_document("registry/contract-registry.json", contradictory))
        self.assertTrue(operation_row_http_contract_errors(write_row))

        # 5. Media-type mismatch with body_class
        media_mismatch = copy.deepcopy(
            next(
                row
                for row in contract["operation_registry"]["operations"]
                if row["body_class"] == "non_streaming_json"
                and "200" in row["http_binding"].get("responses", {})
                and "content" in row["http_binding"]["responses"]["200"]
            )
        )
        media_mismatch["http_binding"]["responses"]["200"]["content"] = {
            "application/x-ndjson": {"schema": {"type": "object"}}
        }
        self.assertTrue(operation_row_http_contract_errors(media_mismatch))


if __name__ == "__main__":
    unittest.main()
