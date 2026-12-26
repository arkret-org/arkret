from __future__ import annotations

import sys
import unittest


# --- Suite section: admission_boundaries ---
"""Reference projections over already verified facts; no authority is inferred here."""

from dataclasses import dataclass
from functools import lru_cache
from math import inf

from jsonschema import Draft202012Validator, ValidationError, validators
from referencing.jsonschema import DRAFT202012

from tools.artifact_lint.core import build_schema_registry, schema_format_checker
from tools.generators.lib.reference_json import jcs_bytes

MIB = 1 << 20
PEER_OUTER = 2 * MIB
MAX_SAFE_INTEGER = (1 << 53) - 1
LIMITS = (MIB, 4*MIB, 4*MIB, 8*MIB, 8*MIB, 16*MIB, 16*MIB)


def attachment_segments(size, segment):
    if (type(size) is not int or type(segment) is not int or not 0 <= size <= MAX_SAFE_INTEGER
            or not 1024 <= segment <= 8 * MIB):
        raise ValueError("segment_bounds_invalid")
    whole, remaining = divmod(size, segment)
    count = max(1, whole + bool(remaining))
    if count > MIB:
        raise ValueError("segment_bounds_invalid")
    return count


def _canonical_limit(validator, limit, instance, schema):
    if len(jcs_bytes(instance)) > limit:
        yield ValidationError("payload_too_large")


@lru_cache(maxsize=1)
def bounded_schema_validator():
    """Apply byte limits recursively, including across external Schema references."""
    dialect = validators.extend(Draft202012Validator, {"x-arkret-max-canonical-bytes": _canonical_limit})
    registry = build_schema_registry()
    # Do not let an external document switch the validator back to stock Draft 2020-12.
    resources = [(uri, DRAFT202012.create_resource(
        {k: v for k, v in resource.contents.items() if k != "$schema"}))
        for uri, resource in registry.items() if isinstance(resource.contents, dict)]
    return dialect({}, registry=registry.with_resources(resources), format_checker=schema_format_checker())


def validate_bounded(value, schema):
    bounded_schema_validator().evolve(schema=schema).validate(value)


def cleanup_outer_bytes(total, event, material):
    outer = total - event - material
    if not 0 <= outer <= PEER_OUTER:
        raise ValueError("payload_too_large")
    return outer


def peer_cleanup_outer(body):
    """Measure a verified pure Remove first admission, never a probe or an Add."""
    size = len(jcs_bytes(body))
    if size > 8 * MIB:
        raise ValueError("payload_too_large")
    validate_bounded(body, {"$ref": "https://arkret.org/v1/schemas/"
                            "authority-commit-operations.schema.json#/$defs/peer_submit_request_body"})
    submission = body.get("mls_submission", {})
    if (body["submission_kind"] != "authority_forward"
            or set(submission) != {"commit_event", "welcomes"} or submission["welcomes"]
            or "mls_add_claim_sources" in body
            or not ({"producer_device_evidence", "producer_agent_evidence"} & body.keys())):
        raise ValueError("expected a minimal pure exclusion request")
    return cleanup_outer_bytes(size, len(jcs_bytes(submission["commit_event"])),
                               len(jcs_bytes(body["mls_group_state_material"])))


def checked(value):
    return value if 0 <= value < 1 << 64 else inf


def b64(n):
    numerator = checked(n * 4 + 2)
    return numerator // 3 if numerator != inf else inf


@dataclass(frozen=True)
class Cut:
    slots: int
    occupied: int
    handshake: int
    tree: int
    leaf: int
    info: int
    event: int
    self_outer: int
    has_peer: bool
    inline_tree: bool = False

    def reserve(self, n=1):
        """Inputs already include maxima over applicable submitters and route evidence."""
        if not 1 <= self.occupied <= self.slots or not 1 <= n < self.occupied:
            raise ValueError("invalid tree or remove set")
        d = (self.slots - 1).bit_length()
        m = checked(self.handshake + 7*n + 40*d + 88*(self.occupied - 1))
        t = checked(self.tree + 4 + self.leaf + 2 + 78*d)
        i = checked(self.info + (t if self.inline_tree else 0))
        v = checked(self.event + b64(m))
        common = checked(v + b64(i) + b64(t))
        local = checked(self.self_outer + common)
        peer = checked(PEER_OUTER + common) if self.has_peer else 0
        return v, i, t, local, peer, local, peer

    def single(self):
        return (0,) * len(LIMITS) if self.occupied == 1 else self.reserve()


def exceeds(vector, limits=LIMITS):
    return any(x > y for x, y in zip(vector, limits, strict=True))


def admit(before, after, actual, *, pure_cleanup=False, successor=None):
    if exceeds(actual):
        return "payload_too_large"
    if pure_cleanup:
        return "accepted"
    new = after.single()
    if (before is None or after.occupied > before.occupied or
            after.slots > before.slots or exceeds(new, before.single())) and exceeds(new):
        return "failed_precondition"
    if successor is not None:
        replacement, old_count = successor
        if old_count and exceeds(replacement.reserve(old_count)):
            return "failed_precondition"
    return "accepted"


def approval(*, signed, current, revision=True, fresh=True, unused=True,
             history=False, evidence=True):
    """Called after verifying the target, action, caller and disclosure gates."""
    if history:
        return "original" if evidence else "unverifiable"
    if not (signed and signed == current and revision and fresh and unused and evidence):
        return "no_effect"
    return "consume"


def direct(*, binding=True, approved=False, verified=True, current_base=True,
           installed=True, old_leaves=0, ordinary_state=False):
    if not binding or not verified:
        return "blocked"
    if not approved:
        return "add_welcome" if ordinary_state else "blocked"
    if not current_base:
        return "lost_cas"
    if not installed:
        return "quarantined"
    return "cleanup" if old_leaves else "external_commit"


def manifest(visible, supplied, private=False):
    return (bool(visible) and (not private or len(visible) == 1)
            and len(visible) == len(supplied) and set(supplied) == visible)


def widget(*, isolated=True, enforceable=True, authorized=True, same_instance=True,
           trusted_origin=True, hops=(True,)):
    return (isolated and enforceable and authorized and same_instance and trusted_origin
            and bool(hops) and all(hops))


def agent(source, target, *, rights=True, context_matches=True, registered=False,
          mounted=False, direction=False, disclosure=False, external_tool=False):
    if not rights or not context_matches or external_tool:
        return False
    return source == target or (registered and mounted and direction and disclosure)


def leg(created, committed, expires, *, entering=True):
    return not entering or max(created, committed) < expires


def private_slots(limit, actions):
    states = {}
    for key, action in actions:
        if action == "create":
            if key not in states and sum(x != "terminal" for x in states.values()) < limit:
                states[key] = "active"
        elif key in states and states[key] != "terminal":
            states[key] = action
    return states


def reaction_context(actor, instant, *, original=None):
    """Projection for one fixed epoch, target, scope and normalized emoji."""
    return original if original is not None else (actor, instant // 3600000)


# --- Suite section: check_http_contract_projection ---
"""Check the published HTTP responses and operation idempotency carriers."""

import copy
import json
import unittest

import yaml

from tools.pipeline.operation_http_contract import idempotency_carrier, schema_documents
from tools.pipeline.openapi_projection import decode_openapi
from tools.tests.contracts.test_mls_and_keypackage_contracts import ART, fixture


class HttpContractProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = fixture('protocol-edge-cases')
        catalog = json.loads((ART / 'registry/contract-registry.json').read_text(encoding='utf-8'))
        cls.canonical = {row['operation']: row for row in catalog['operation_registry']['operations']}
        cls.shared = decode_openapi(catalog['http_openapi']['path_items'])
        registry = json.loads((ART / 'registry/operation-registry.json').read_text(encoding='utf-8'))
        cls.registry = {row['operation']: row for row in registry['operations']}
        cls.openapi = yaml.safe_load((ART / 'openapi/arkret-service-api.openapi.yaml').read_text(encoding='utf-8'))
        cls.paths = cls.openapi['paths']

    def operation(self, operation_id):
        method, path = self.canonical[operation_id]['http'].split()
        return self.paths[path][method.lower()]

    def test_http_errors_blob_download_and_head_metadata(self):
        for case in self.vectors['http_error_projection']:
            with self.subTest(operation=case['operation']):
                operation = self.operation(case['operation'])
                responses = operation['responses']
                for status in case.get('expected_problem_statuses', []):
                    self.assertIn('application/problem+json', responses[status]['content'])
                if success := case.get('expected_success_statuses'):
                    self.assertEqual(set(success), {status for status in responses if status.startswith('2')})
                if media_type := case.get('success_media_type'):
                    for status in case['expected_success_statuses']:
                        self.assertEqual(responses[status]['content'][media_type]['schema'],
                                         {'type': 'string', 'format': 'binary'})
                if case.get('direct_blob_delivery'):
                    self.assertFalse(any(status.startswith('3') for status in responses))
                    for response in responses.values():
                        self.assertNotIn('location', {name.lower() for name in response.get('headers', {})})
                    self.assertNotIn('Content-Range', responses['200']['headers'])
                    if '206' in responses:
                        self.assertTrue(responses['206']['headers']['Content-Range']['required'])
                for status in case.get('excluded_statuses', []):
                    self.assertNotIn(status, responses)
                if bodyless := case.get('expected_bodyless_statuses'):
                    self.assertTrue(set(bodyless) <= responses.keys())
                    self.assertTrue(all('content' not in response for response in responses.values()))
                    self.assertIn('Retry-After', responses['429']['headers'])
                    for header in case['expected_metadata_headers']:
                        self.assertTrue(responses['200']['headers'][header]['required'])
                    self.assertFalse(responses['404'].get('headers'))

    def test_http_429_always_requires_retry_after(self):
        for operation_id in self.canonical:
            with self.subTest(operation=operation_id):
                responses = self.operation(operation_id)['responses']
                if '503' in responses:
                    unavailable = responses['503']
                    if '$ref' in unavailable:
                        unavailable = self.openapi['components']['responses'][unavailable['$ref'].split('/')[-1]]
                    self.assertEqual(unavailable['headers']['Retry-After'], {'$ref': '#/components/headers/RetryAfter'})
                if '429' not in responses:
                    continue
                response = responses['429']
                if ref := response.get('$ref'):
                    prefix = '#/components/responses/'
                    self.assertTrue(ref.startswith(prefix))
                    response = self.openapi['components']['responses'][ref.removeprefix(prefix)]
                self.assertTrue(response['headers']['Retry-After']['required'])

    def test_carriers_cover_exact_active_set_and_reject_invalid_catalogs(self):
        documents = schema_documents(ART / 'schemas')
        self.assertEqual(self.canonical.keys(), self.registry.keys())
        for operation_id, row in self.canonical.items():
            with self.subTest(operation=operation_id):
                path = row['http'].split()[1]
                carrier = idempotency_carrier(row, self.shared.get(path, {}), documents)
                self.assertEqual(self.registry[operation_id].get('idempotency_carrier'), carrier)
                self.assertEqual(self.operation(operation_id).get('x-arkret-idempotency-carrier'), carrier)
                self.assertEqual(carrier is not None, row.get('idempotency_mechanism') == 'idempotency_key')
        for case in self.vectors['idempotency_carrier_projection']:
            with self.subTest(case=case):
                row = copy.deepcopy(self.canonical[case['operation']])
                path = row['http'].split()[1]
                if mutation := case.get('binding_mutation'):
                    parameters = row['http_binding'].setdefault('parameters', [])
                    if mutation == 'add_header':
                        parameters.append({'in': 'header', 'name': 'Idempotency-Key'})
                    else:
                        self.assertEqual(mutation, 'remove_header')
                        parameters[:] = [item for item in parameters if item.get('name') != 'Idempotency-Key']
                    with self.assertRaisesRegex(ValueError, case['expected_error']):
                        idempotency_carrier(row, self.shared.get(path, {}), documents)
                else:
                    self.assertEqual(case['expected_carrier'], self.registry[case['operation']].get('idempotency_carrier'))


# --- Suite section: test_account_subscribe_control_frames ---
"""Account Subscribe control-frame shapes are distinct from stream trace order."""

import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).resolve().parents[3] / "spec/v1/artifacts/schemas"
CURSOR = "ak:cursor:e2e-2-0f05aefe-3f03-4338-86bf-a92998f45f19"
CONTROL_KINDS = (
    "catchup_complete",
    "checkpoint",
    "dropped",
    "heartbeat",
    "resync_required",
    "unauthorized",
)
CURSOR_KINDS = {"delta", "catchup_complete", "checkpoint", "dropped"}
HOLDOFF_KINDS = {"dropped", "resync_required"}


def minimal_frame(kind):
    frame = {"kind": kind}
    if kind in CURSOR_KINDS:
        frame["cursor"] = CURSOR
    return frame


class AccountSubscribeControlFramesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        documents = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in SCHEMAS.glob("*.schema.json")
        }
        registry = Registry().with_resources(
            (doc["$id"], Resource.from_contents(doc)) for doc in documents.values()
        )
        cls.validator = Draft202012Validator(
            {"$ref": documents["account-subscribe-frame.schema.json"]["$id"]},
            registry=registry,
        )

    def test_every_minimal_control_frame_is_reachable(self):
        for kind in CONTROL_KINDS:
            with self.subTest(kind=kind):
                self.validator.validate(minimal_frame(kind))

    def test_controls_cannot_carry_data_or_a_retired_carrier(self):
        self.validator.validate({**minimal_frame("delta"), "realms_page": {}})
        for kind in CONTROL_KINDS:
            for field in ("realms_page", "agent_draft_pending_intents"):
                with self.subTest(kind=kind, field=field):
                    self.assertFalse(
                        self.validator.is_valid({**minimal_frame(kind), field: {}})
                    )

    def test_cursor_is_required_or_forbidden_by_kind(self):
        for kind in ("delta", *CONTROL_KINDS):
            frame = minimal_frame(kind)
            with self.subTest(kind=kind):
                if "cursor" in frame:
                    del frame["cursor"]
                else:
                    frame["cursor"] = CURSOR
                self.assertFalse(self.validator.is_valid(frame))

    def test_only_gap_and_reset_may_carry_a_reconnect_holdoff(self):
        for kind in ("delta", *CONTROL_KINDS):
            with self.subTest(kind=kind):
                frame = {**minimal_frame(kind), "reconnect_after_ms": 1000}
                self.assertEqual(self.validator.is_valid(frame), kind in HOLDOFF_KINDS)


# --- Suite section: test_admission_boundaries ---
"""Acceptance vectors for authorization cuts, recovery capacity and client isolation."""

import base64
import itertools
import json
import unittest
from dataclasses import replace

from tools.artifact_lint.core import ARTIFACTS, Lint
from tools.artifact_lint.foundation import check_protocol_time_tolerance_closure

BASE = Cut(4, 3, 700, 2000, 300, 512, 1024, 2048, True)
ACTUAL = (1000,) * 7


class AdmissionBoundaries(unittest.TestCase):
    def test_protocol_clocks(self):
        lint = Lint()
        check_protocol_time_tolerance_closure(lint)
        self.assertEqual(lint.errors, [])
        for a, b in itertools.product((-1, 0, 1), repeat=2):
            self.assertEqual(leg(a, b, 0), a == b == -1)
            self.assertTrue(leg(a, b, 0, entering=False))

    def test_first_and_historical_vote(self):
        signed = ("did", "method", "key", "approval")
        self.assertEqual(approval(signed=signed, current=signed), "consume")
        for key in (None, ("did", "method", "new", "approval"), signed[:-1] + ("other",)):
            self.assertEqual(approval(signed=signed, current=key), "no_effect")
            self.assertEqual(approval(signed=signed, current=key, history=True), "original")
        for gate in ("revision", "fresh", "unused", "evidence"):
            self.assertEqual(approval(signed=signed, current=signed, **{gate: False}), "no_effect")
        self.assertEqual(approval(signed=signed, current=None, history=True,
                                  evidence=False), "unverifiable")

    def test_direct_continuity(self):
        path = ARTIFACTS / "fixtures/direct-conversation-runtime-endpoint-repair-fixture.json"
        rows = json.loads(path.read_text(encoding="utf-8"))["bound_group_continuity"]
        self.assertEqual(len(rows), 8)
        for row in rows:
            self.assertEqual(direct(**row["facts"]), row["expected"], row["case_id"])

    def test_reservation(self):
        exact = replace(BASE, event=BASE.event + MIB - BASE.single()[0])
        self.assertEqual(admit(None, exact, ACTUAL), "accepted")
        self.assertEqual(admit(exact, replace(exact, event=exact.event+1), ACTUAL),
                         "failed_precondition")
        for changed in (replace(exact, slots=8), replace(exact, occupied=4),
                        replace(exact, slots=8, occupied=5),
                        replace(exact, leaf=1 << 64)):
            self.assertEqual(admit(exact, changed, ACTUAL), "failed_precondition")
            self.assertEqual(admit(exact, changed, ACTUAL, pure_cleanup=True), "accepted")
        self.assertEqual(admit(exact, exact, ACTUAL, successor=(exact, 2)), "failed_precondition")
        self.assertEqual(admit(exact, exact, ACTUAL, successor=(exact, 1)), "accepted")
        self.assertEqual(admit(None, replace(BASE, slots=8192, occupied=6000,
                         tree=3000000), ACTUAL), "accepted")
        for i, limit in enumerate(LIMITS):
            oversized = list(ACTUAL)
            oversized[i] = limit + 1
            self.assertEqual(admit(BASE, BASE, oversized, pure_cleanup=True), "payload_too_large")

    def test_small_tree_wire_lengths(self):
        # Serialize 0x0001 path nodes with the longest leaf-by-leaf resolution.
        def vector(payload):
            n = len(payload)
            return (bytes([n]) if n < 64 else (n | 0x4000).to_bytes(2, "big")) + payload
        ciphertext = vector(bytes(32)) + vector(bytes(48))
        for slots in (2, 4, 8):
            for mask in range(1, 1 << slots):
                leaves = {j for j in range(slots) if mask & (1 << j)}
                if len(leaves) < 2:
                    continue
                cap = replace(BASE, slots=slots, occupied=len(leaves))
                for sender, removed in itertools.permutations(leaves, 2):
                    path = bytearray()
                    for level in range((slots-1).bit_length()):
                        count = sum((j >> level) == ((sender >> level) ^ 1)
                                    for j in leaves - {removed})
                        if count:
                            path.extend(vector(bytes(32)) + vector(ciphertext * count))
                    wire = bytes(cap.handshake) + bytes(7) + path
                    actual = len(base64.urlsafe_b64encode(wire).rstrip(b"="))
                    self.assertLessEqual(cap.event + actual, cap.single()[0])

    def test_private_manifest_and_quota(self):
        self.assertTrue(manifest({"private"}, ["private"], private=True))
        self.assertTrue(manifest({"project"}, ["project"]))
        for heads in (["project", "project"], ["project", "control"], ["other"], []):
            self.assertFalse(manifest({"project"}, heads))
        self.assertFalse(manifest({"private", "project"}, ["private", "project"], True))
        actions = [("a", "create"), ("a", "paused"), ("a", "solo"), ("b", "create")]
        self.assertEqual(private_slots(1, actions), {"a": "solo"})
        actions += [("a", "terminal"), ("b", "create"), ("a", "terminal"), ("c", "create")]
        self.assertEqual(private_slots(1, actions), {"a": "terminal", "b": "active"})

    def test_client_isolation(self):
        self.assertTrue(widget())
        for key in ("isolated", "enforceable", "authorized", "same_instance", "trusted_origin"):
            self.assertFalse(widget(**{key: False}))
        self.assertFalse(widget(hops=(True, False)))
        for scope in ("a", "b"):
            self.assertTrue(agent(scope, scope))
            self.assertFalse(agent(scope, scope, external_tool=True))
            self.assertFalse(agent(scope, scope, context_matches=False))
        self.assertFalse(agent("a", "b"))
        exchange = dict(registered=True, mounted=True, direction=True, disclosure=True)
        self.assertTrue(agent("a", "private", **exchange))
        for key in exchange:
            self.assertFalse(agent("a", "private", **{**exchange, key: False}))
        original = reaction_context("author", 1)
        self.assertEqual(original, reaction_context("author", 2))
        self.assertNotEqual(original, reaction_context("other", 1))
        self.assertNotEqual(original, reaction_context("author", 3600000))
        self.assertEqual(original, reaction_context("moderator", 3600000, original=original))


# --- Suite section: test_artifact_operation_id_references ---
"""Mutation tests for the artifact operation-id reference gate.

Every operation reference must resolve or carry a documented exception.
"""


import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_ARTIFACT_OPERATION_ID_REFERENCES_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ARTIFACT_OPERATION_ID_REFERENCES_ROOT))

from tools.artifact_lint import bindings as _op_ref_gate
from tools.artifact_lint import core
from tools.artifact_lint.core import Lint

REGISTRY = {
    "operations": [
        {"operation": "ak.self.events.command.submit.v1"},
        {"operation": "ak.server.read.describe.v1"},
    ],
}

OP_REF_PROBE_FIXTURE = {
    "suite": "probe",
    "cases": [{"operation": "ak.self.events.command.submit.v1"}],
}

EMPTY_LEDGER: dict = {"references": []}

NEGATIVE_ROW = {
    "token": "ak.self.events.command.unregistered.v1",
    "artifact": "spec/v1/artifacts/fixtures/probe-fixture.json",
    "kind": "negative_token",
    "case": "reject_unregistered_operation_token",
    "rationale": "the case asserts that an unregistered operation token is refused",
}


class ArtifactOperationIdReferenceTest(unittest.TestCase):
    """Each test mutates one thing and asserts the gate notices."""

    def run_gate(
        self,
        *,
        registry: dict | None = None,
        fixtures: dict[str, dict] | None = None,
        ledger: dict | None = None,
    ) -> list[str]:
        registry = REGISTRY if registry is None else registry
        fixtures = {"fixtures/probe-fixture.json": OP_REF_PROBE_FIXTURE} if fixtures is None else fixtures
        ledger = EMPTY_LEDGER if ledger is None else ledger

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            artifacts_root = root / "spec" / "v1" / "artifacts"
            (artifacts_root / "registry").mkdir(parents=True)
            (artifacts_root / "registry" / "operation-registry.json").write_text(
                json.dumps(registry, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            for name, document in fixtures.items():
                path = artifacts_root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
            tools = root / "tools"
            tools.mkdir()
            ledger_path = tools / "artifact-operation-id-reference-exemptions.json"
            if ledger is not False:
                ledger_path.write_text(
                    json.dumps(ledger, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )

            lint = Lint()
            with mock.patch.object(_op_ref_gate, "ARTIFACTS", artifacts_root), mock.patch.object(
                _op_ref_gate, "OPERATION_ID_REFERENCE_LEDGER_PATH", ledger_path
            ), mock.patch.object(core, "ROOT", root), mock.patch.object(_op_ref_gate, "ROOT", root):
                _op_ref_gate.check_artifact_operation_id_references(lint)
            return lint.errors

    # ---- baselines -------------------------------------------------------

    def test_the_probe_tree_is_green(self) -> None:
        """Without a mutation nothing fires, so every red below is the mutation."""
        self.assertEqual([], self.run_gate())

    def test_the_committed_spec_is_green(self) -> None:
        """The real tree passes, so the rule still matches real artifacts."""
        lint = Lint()
        _op_ref_gate.check_artifact_operation_id_references(lint)
        self.assertEqual([], lint.errors)

    def test_the_committed_ledger_carries_only_documented_kinds(self) -> None:
        """Every real row parses, so no row is silently ignored at runtime."""
        document = json.loads(
            _op_ref_gate.OPERATION_ID_REFERENCE_LEDGER_PATH.read_text(encoding="utf-8")
        )
        rows = document["references"]
        self.assertTrue(rows, "an empty ledger would make the gate untested in practice")
        for row in rows:
            self.assertEqual(row["kind"], "negative_token")
            self.assertNotIn("owner_report", row)
            self.assertIsInstance(row.get("rationale"), str)
            self.assertTrue(row["rationale"].strip())

    # ---- the main rule ---------------------------------------------------

    def test_an_unregistered_reference_turns_the_gate_red(self) -> None:
        fixture = {
            "suite": "probe",
            "cases": [{"operation": "ak.self.committed_event.delivery_status.resource.get.v1"}],
        }
        errors = self.run_gate(fixtures={"fixtures/probe-fixture.json": fixture})
        self.assertEqual(1, len(errors), errors)
        self.assertIn("ak.self.committed_event.delivery_status.resource.get.v1", errors[0])

    def test_a_reference_inside_free_text_is_caught_too(self) -> None:
        """The dangling reference report found one inside a case's action string."""
        fixture = {
            "suite": "probe",
            "semantic_cases": [
                {"action": "GET ak.self.committed_event.delivery_status.resource.get.v1"}
            ],
        }
        errors = self.run_gate(fixtures={"fixtures/probe-fixture.json": fixture})
        self.assertEqual(1, len(errors), errors)

    def test_an_unknown_version_suffix_is_a_distinct_token(self) -> None:
        """ak.server.read.describe.v9 must not resolve through describe.v1."""
        fixture = {"suite": "probe", "cases": [{"x": "ak.server.read.describe.v9"}]}
        errors = self.run_gate(fixtures={"fixtures/probe-fixture.json": fixture})
        self.assertEqual(1, len(errors), errors)
        self.assertIn("ak.server.read.describe.v9", errors[0])

    def test_a_name_outside_the_registered_surfaces_is_not_scanned(self) -> None:
        """Other ak.* families are governed by their own naming rules."""
        fixture = {"suite": "probe", "cases": [{"x": "ak.vector.fanout.route_miss.v1"}]}
        self.assertEqual(
            [], self.run_gate(fixtures={"fixtures/probe-fixture.json": fixture})
        )

    def test_the_registry_itself_is_not_scanned_against_itself(self) -> None:
        """Otherwise every row would report its own id as unresolved prose."""
        self.assertEqual([], self.run_gate())

    # ---- the ledger ------------------------------------------------------

    def test_a_ledger_row_licenses_exactly_its_own_artifact(self) -> None:
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        self.assertEqual(
            [],
            self.run_gate(
                fixtures={"fixtures/probe-fixture.json": fixture},
                ledger={"references": [NEGATIVE_ROW]},
            ),
        )

    def test_the_same_token_in_another_artifact_is_still_red(self) -> None:
        """An exemption is per artifact, so it cannot shield a second reference."""
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={
                "fixtures/probe-fixture.json": fixture,
                "fixtures/other-fixture.json": fixture,
            },
            ledger={"references": [NEGATIVE_ROW]},
        )
        self.assertEqual(1, len(errors), errors)
        self.assertIn("other-fixture.json", errors[0])

    def test_retired_owned_gap_is_rejected(self) -> None:
        row = dict(NEGATIVE_ROW)
        row["kind"] = "owned_gap"
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={"fixtures/probe-fixture.json": fixture},
            ledger={"references": [row]},
        )
        self.assertEqual(2, len(errors), errors)
        self.assertIn("kind must be negative_token", errors[0])

    def test_a_negative_token_must_name_its_case(self) -> None:
        row = dict(NEGATIVE_ROW)
        row.pop("case")
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={"fixtures/probe-fixture.json": fixture},
            ledger={"references": [row]},
        )
        self.assertEqual(2, len(errors), errors)
        self.assertIn("asserts the rejection", errors[0])

    def test_a_negative_token_whose_case_is_absent_from_fixture_is_rejected(self) -> None:
        row = dict(NEGATIVE_ROW)
        row["case"] = "nonexistent_case_id"
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={"fixtures/probe-fixture.json": fixture},
            ledger={"references": [row]},
        )
        self.assertEqual(1, len(errors), errors)
        self.assertIn("does not exist or does not carry", errors[0])

    def test_a_negative_token_may_not_claim_an_owner(self) -> None:
        """A deliberate refusal case is not a gap waiting to be closed."""
        row = dict(NEGATIVE_ROW)
        row["owner_report"] = "probe-operation-reference"
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={"fixtures/probe-fixture.json": fixture},
            ledger={"references": [row]},
        )
        self.assertEqual(2, len(errors), errors)
        self.assertIn("unexpected member", errors[0])

    def test_an_unknown_kind_is_rejected(self) -> None:
        row = dict(NEGATIVE_ROW)
        row["kind"] = "historical"
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={"fixtures/probe-fixture.json": fixture},
            ledger={"references": [row]},
        )
        self.assertEqual(2, len(errors), errors)
        self.assertIn("kind must be negative_token", errors[0])

    def test_a_row_without_a_rationale_is_rejected(self) -> None:
        row = dict(NEGATIVE_ROW)
        row["rationale"] = "   "
        fixture = {
            "suite": "probe",
            "cases": [
                {
                    "case_id": "reject_unregistered_operation_token",
                    "operation": "ak.self.events.command.unregistered.v1",
                }
            ],
        }
        errors = self.run_gate(
            fixtures={"fixtures/probe-fixture.json": fixture},
            ledger={"references": [row]},
        )
        self.assertEqual(2, len(errors), errors)
        self.assertIn("no rationale", errors[0])

    # ---- exception validation ----------------------------------------

    def test_a_row_whose_token_became_registered_turns_the_gate_red(self) -> None:
        row = dict(NEGATIVE_ROW)
        row["token"] = "ak.self.events.command.submit.v1"
        errors = self.run_gate(ledger={"references": [row]})
        self.assertEqual(1, len(errors), errors)
        self.assertIn("contradicts", errors[0])

    def test_a_registered_negative_token_says_the_case_is_contradicted(self) -> None:
        row = dict(NEGATIVE_ROW)
        row["token"] = "ak.self.events.command.submit.v1"
        errors = self.run_gate(ledger={"references": [row]})
        self.assertEqual(1, len(errors), errors)
        self.assertIn("contradicts", errors[0])

    def test_a_row_no_artifact_carries_any_more_turns_the_gate_red(self) -> None:
        errors = self.run_gate(ledger={"references": [NEGATIVE_ROW]})
        self.assertEqual(1, len(errors), errors)
        self.assertIn("does not name the token", errors[0])

    def test_an_unparseable_ledger_turns_the_gate_red(self) -> None:
        errors = self.run_gate(ledger=False)
        self.assertTrue(errors)
        self.assertIn("unable to parse ledger", errors[0])


# --- Suite section: test_capacity ---
"""Wire-size projections for already authorized and verified protocol transitions."""

import copy
import json
import unittest
from dataclasses import replace

from jsonschema import ValidationError

from tools.artifact_lint.core import ARTIFACTS
from tools.generators import regenerate_agent_authority_evidence_fixture as identities
from tools.generators.lib.reference_json import jcs_bytes


def artifact(name):
    return json.loads((ARTIFACTS / name).read_text(encoding="utf-8"))


def request(agent):
    """Build both producer wire shapes with signed fixture identities, without executing MLS."""
    case = artifact("fixtures/agent-authority-evidence-fixture.json")["cases"][0]
    template = artifact("fixtures/mls-cross-station-welcome-replication-fixture.json")[
        "schema_validation_cases"][0]["instance"]
    event = template["event_submission"]["event"]
    controller = identities.CONTROLLER
    at = case["producer_event"]["created_at"]
    method = identities.AGENT_METHOD if agent else identities.CONTROLLER_METHOD
    seed = identities.AGENT_RUNTIME_SEED if agent else identities.CONTROLLER_SEED
    actor = case["producer_event"]["actor_id"] if agent else {
        "kind": "account", "account_id": controller["endpoint"]["bundle"]["account_id"]}
    signed = identities.sign_event(
        dict(kind=event["kind"], scope_ref=event["scope_ref"], created_at=at,
             actor_id=actor, payload=event["payload"]), seed, method, at)
    body = dict(submission_kind="authority_forward", session_anchor_at=at,
                mls_submission=dict(commit_event=signed, welcomes=[]),
                mls_group_state_material=dict(group_info_base64url="YQ", ratchet_tree_base64url="Yg"))
    if agent:
        body["producer_agent_evidence"] = dict(
            endpoint_bundle_ref=controller["endpoint"]["endpoint_bundle_ref"],
            authenticated_signer_evidence=case["authenticated_signer_evidence"],
            agent_authority_state_evidence=case["evidence"],
            controller_account_gate_attestation=case["controller_account_gate_attestation"],
            authority_resolution=identities.STATION_RESOLUTION)
    else:
        original = identities.controller_evidence()
        commit = template["source_commit"]
        body["endpoint_auth_bundles"] = [controller["endpoint"]]
        revision = {k: commit[k] for k in ("commit_id", "stream_position")}
        auth = dict(event_id=signed["event_id"], verification_method=method,
                    destination_service_id="ak:did_core:web:governor.example",
                    forward_body_digest=identities.sha256_jcs(body),
                    authorization_ref=dict(revision, event_id=controller["authorize_event"]["event_id"],
                                           stream_ref=commit["stream_ref"]),
                    revision=revision, governance_generation="0", accepted_at=at)
        body["producer_service_resolution"] = original["service_resolution"]
        body["producer_device_evidence"] = dict(
            endpoint_liveness_attestation=original["endpoint_liveness_attestation"],
            event_authorization=auth)
    return copy.deepcopy(body)


class CapacityTests(unittest.TestCase):
    def test_verified_shapes(self):
        for agent in (False, True):
            body = request(agent)
            size = peer_cleanup_outer(body)
            self.assertEqual(size, len(jcs_bytes(body))
                             - len(jcs_bytes(body["mls_submission"]["commit_event"]))
                             - len(jcs_bytes(body["mls_group_state_material"])))
            self.assertLess(size, PEER_OUTER)

    def test_peer_reserve_is_route_wide(self):
        contract = artifact("registry/contract-registry.json")["content_encryption_contract"]["peer_mls_cleanup"]
        self.assertEqual(contract["max_outer_canonical_bytes"], PEER_OUTER)
        self.assertEqual(contract["max_request_canonical_bytes"], 8 * MIB)
        self.assertEqual(contract["max_producer_bundle_entries"], 1)
        self.assertEqual(contract["reserved_routes"], ["human_device", "owned_agent"])
        for agent in (False, True):
            body = request(agent)
            cut = Cut(2, 2, 700, 2000, 300, 512, 1024, 2048, True)
            actual = (1000,) * 7
            self.assertLess(peer_cleanup_outer(body), PEER_OUTER)
            self.assertEqual(admit(None, cut, actual), "accepted")
            self.assertEqual(cut.single()[4] - cut.single()[3], PEER_OUTER - cut.self_outer)
            self.assertEqual(replace(cut, has_peer=False).single()[4], 0)
        large = replace(cut, tree=3800000, info=850000)
        exact = replace(large, event=large.event + 8*MIB - large.single()[4])
        self.assertEqual(exact.single()[4], 8*MIB)
        self.assertEqual(admit(None, exact, actual), "accepted")
        over = replace(exact, event=exact.event + 1)
        self.assertEqual(admit(None, over, actual), "failed_precondition")
        self.assertEqual(admit(None, over, exact.single(), pure_cleanup=True), "accepted")
        self.assertEqual(admit(None, over, over.single(), pure_cleanup=True), "payload_too_large")

    def test_schema_limits_at_exact_jcs_size(self):
        self.assertEqual(cleanup_outer_bytes(PEER_OUTER + 800, 500, 300), PEER_OUTER)
        with self.assertRaisesRegex(ValueError, "payload_too_large"):
            cleanup_outer_bytes(PEER_OUTER + 801, 500, 300)
        # Exercise each length predicate independently. Structural maxima may be smaller.
        for file, name, limit in (
            ("did-binding-contracts", "normalized_did_document", 262144),
            ("identity-resolution", "webvh_method_history_evidence", MIB),
            ("identity-resolution", "authenticated_service_resolution", 1376256),
            ("endpoint-auth-bundle", "bundle_entry", 262144),
            ("account-device-signer-evidence", "forward_account_device_signer_evidence", 65536),
            ("agent-authority-evidence", "agent_producer_evidence", 1802240),
        ):
            schema = artifact(f"schemas/{file}.schema.json")["$defs"][name]
            key = "x-arkret-max-canonical-bytes"
            self.assertEqual(schema[key], limit)
            text = "é" + "a" * (limit - 4)
            validate_bounded(text, {key: schema[key]})
            with self.assertRaisesRegex(ValidationError, "payload_too_large"):
                validate_bounded(text + "a", {key: schema[key]})

    def test_nested_proof_and_dictionary(self):
        for agent in (True, False):
            body = request(agent)
            resolution = (body["producer_agent_evidence"]["authority_resolution"]
                          if agent else body["producer_service_resolution"])
            doc = resolution["normalized_did_document"]
            doc["contexts"] = ["a" * 262144]
            with self.assertRaisesRegex(ValidationError, "payload_too_large"):
                peer_cleanup_outer(body)
        peer = artifact("schemas/authority-commit-operations.schema.json")["$defs"]["peer_submit_request_body"]
        rule, = [r for r in peer["allOf"] if "endpoint_auth_bundles" in
                 r.get("then", {}).get("properties", {})]
        candidate = dict(submission_kind="authority_forward", mls_submission={},
                         endpoint_auth_bundles=[{}, {}])
        with self.assertRaises(ValidationError):
            validate_bounded(candidate, rule)
        validate_bounded(dict(candidate, mls_add_claim_sources=[{}]), rule)
        self.assertNotIn("maxItems", artifact("schemas/endpoint-auth-bundle.schema.json")["$defs"]["dictionary"])

    def test_stream_descriptor_limits(self):
        self.assertEqual(attachment_segments(0, 1024), 1)
        for segment in (1024, 8 * MIB):
            self.assertEqual(attachment_segments(segment * MIB, segment), MIB)
            with self.assertRaisesRegex(ValueError, "segment_bounds_invalid"):
                attachment_segments(segment * MIB + 1, segment)
        cases = artifact("fixtures/blob-stream-aead-fixture.json")["cases"]
        for row in next(case for case in cases if case.get("declared_only"))["cases"]:
            self.assertEqual(row["expected"]["error_code"], "schema_violation")
            with self.assertRaisesRegex(ValueError, row["expected"]["reason_code"]):
                attachment_segments(row["declared"]["size_bytes"], row["declared"]["segment_bytes"])
        descriptor = artifact("fixtures/blob-content-key-fixture.json")["descriptor_cases"][0]["descriptor"]
        schema = {"$ref": "https://arkret.org/v1/schemas/blob.schema.json#/$defs/encrypted_attachment"}
        validate_bounded(descriptor, schema)
        for key, value in (("nonce", "AA"), ("nonce_prefix", "AA"), ("segment_count", 1),
                           ("ciphertext_digest", "sha256:" + "0" * 64)):
            with self.assertRaises(ValidationError):
                validate_bounded(dict(descriptor, **{key: value}), schema)


# --- Suite section: test_cursor_negative_fixture ---
import base64
import copy
import json
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_contact_round_kat import CASE_ID, CHECK_CURSOR_NEGATIVE_FIXTURE_FIXTURE as FIXTURE, MAX_DECODED_BODY_BYTES, MAX_ENCODED_BODY_CHARS, MAX_WIRE_CHARS, PREFIX, resolve_schema_ref, validation_errors


class CursorNegativeFixtureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def oversized_case(self, document: dict | None = None) -> dict:
        source = document if document is not None else self.document
        return next(
            case
            for case in source["vectors"][0]["cases"]
            if case["case_id"] == CASE_ID
        )

    def test_committed_vector_hits_the_production_pre_decode_size_branch(self) -> None:
        self.assertEqual(MAX_DECODED_BODY_BYTES, 4096)
        self.assertEqual(MAX_ENCODED_BODY_CHARS, 5462)
        self.assertEqual(MAX_WIRE_CHARS, 5472)
        self.assertEqual(validation_errors(self.document), [])
        encoded = self.oversized_case()["input_cursor"].removeprefix(PREFIX)
        self.assertEqual(len(encoded), 6000)

    def test_body_and_subscribe_transport_boundaries(self) -> None:
        controls = self.document["vectors"][0]["decoded_body_size_controls"]
        cursor_doc, cursor_def = resolve_schema_ref(controls["cursor_schema_ref"])
        self.assertEqual(cursor_def["maxLength"], MAX_WIRE_CHARS)
        frame_entries = [
            (ref, *resolve_schema_ref(ref))
            for ref in controls["subscribe_frame_schema_refs"]
        ]
        self.assertEqual(
            [ref for ref, _, _ in frame_entries],
            [
                "account-subscribe-frame.schema.json#/properties/cursor",
                "committed-event-subscribe-frame.schema.json#/properties/cursor",
            ],
        )
        resources_by_id = {cursor_doc["$id"]: Resource.from_contents(cursor_doc)}
        for _, frame_doc, _ in frame_entries:
            resources_by_id[frame_doc["$id"]] = Resource.from_contents(frame_doc)
        registry = Registry().with_resources(resources_by_id.items())
        frame_validators = [
            Draft202012Validator(
                {"$ref": frame_doc["$id"] + "#" + ref.split("#", 1)[1]},
                registry=registry,
            )
            for ref, frame_doc, _ in frame_entries
        ]
        sizes = [case["decoded_bytes"] for case in controls["cases"]]
        self.assertEqual(sizes, [1521, 1522, 4095, 4096, 4097])

        def canonical(body: dict) -> bytes:
            return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        for case in controls["cases"]:
            with self.subTest(decoded_bytes=case["decoded_bytes"]):
                body = controls["base_body"].copy()
                self.assertEqual(body["_pad"], "")
                body["_pad"] = "x" * (case["decoded_bytes"] - len(canonical(body)))
                decoded = canonical(body)
                self.assertEqual(len(decoded), case["decoded_bytes"])
                suffix = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
                wire = PREFIX + suffix
                if case["decoded_bytes"] == 4096:
                    self.assertEqual(len(suffix), MAX_ENCODED_BODY_CHARS)
                    self.assertEqual(len(wire), MAX_WIRE_CHARS)
                if case["decoded_bytes"] == 4097:
                    self.assertGreater(len(suffix), MAX_ENCODED_BODY_CHARS)
                    self.assertGreater(len(wire), MAX_WIRE_CHARS)
                self.assertEqual(len(decoded) <= MAX_DECODED_BODY_BYTES, case["decode_ok"])
                for transport in frame_validators:
                    self.assertEqual(transport.is_valid(wire), case["subscribe_frame_ok"])

    def test_broken_fixture_schema_fragment_fails_resolution(self) -> None:
        mutated = copy.deepcopy(self.document)
        mutated["vectors"][0]["decoded_body_size_controls"]["subscribe_frame_schema_refs"][0] = (
            "account-subscribe-frame.schema.json#/$defs/cursor_value"
        )
        errors = validation_errors(mutated)
        self.assertTrue(
            any("account-subscribe-frame.schema.json#/$defs/cursor_value" in err for err in errors),
            errors,
        )
        with self.assertRaises(KeyError):
            resolve_schema_ref("account-subscribe-frame.schema.json#/$defs/cursor_value")

    def test_under_ceiling_1024_character_cursor_is_not_classified_as_oversized(self) -> None:
        mutated = copy.deepcopy(self.document)
        self.oversized_case(mutated)["input_cursor"] = PREFIX + "A" * 1024
        self.assertTrue(
            any("requires > 5462" in error for error in validation_errors(mutated))
        )

    def test_exact_encoded_ceiling_does_not_count_as_oversized(self) -> None:
        mutated = copy.deepcopy(self.document)
        self.oversized_case(mutated)["input_cursor"] = (
            PREFIX + "A" * MAX_ENCODED_BODY_CHARS
        )
        self.assertTrue(
            any("requires > 5462" in error for error in validation_errors(mutated))
        )

    def test_oversized_non_base64url_does_not_satisfy_the_vector(self) -> None:
        mutated = copy.deepcopy(self.document)
        self.oversized_case(mutated)["input_cursor"] = PREFIX + "!" * 6000
        errors = validation_errors(mutated)
        self.assertTrue(any("base64url alphabet" in error for error in errors))
        self.assertTrue(any("not valid base64url" in error for error in errors))


# --- Suite section: test_deployment_and_authentication ---
"""Exercise role multiplicity, transport alternatives and same-instance proof aliases."""
import unittest

from tools.artifact_lint.foundation import authentication_errors
from tools.artifact_lint.core import TOOLS_ROOT
from tools.artifact_lint.foundation import deployment_errors
from tools.tests.contracts.test_event_acceptance import document


class DeploymentAndAuthentication(unittest.TestCase):
    def test_minimum_roles_and_overlap(self):
        registry = document("registry/operation-registry.json")
        for mutation in ("duplicate", "wrong direction", "missing MIMI", "capture leak"):
            profiles = document("profiles/conformance-profiles.json")
            rows = profiles["profile_requirements"]
            station = rows["ak.profile.station.v1"]["conditional_operation_requirements"]
            with self.subTest(mutation=mutation):
                self.assertFalse(list(deployment_errors(registry, profiles)))
                if mutation == "duplicate":
                    station["ice"]["provide"] *= 2
                elif mutation == "wrong direction":
                    rows["ak.profile.agent_runtime.v1"]["operation_requirements"][1]["direction"] = "provide"
                elif mutation == "missing MIMI":
                    rows["ak.profile.mimi_interop.v1"]["operation_requirements"].pop()
                else:
                    row = rows["ak.profile.media_service_binding.v1"]
                    row["operation_requirements"].extend(row["conditional_operation_requirements"]["capture"]["operations"])
                self.assertTrue(list(deployment_errors(registry, profiles)))

    def test_reject_lost_transport_or_signature_mirror(self):
        import json
        inventory = json.loads((TOOLS_ROOT / "data/registries/authentication-branches.json").read_text())
        ops = document("registry/operation-registry.json")["operations"]
        schemes = document("registry/contract-registry.json")["http_openapi"]["document"]["components"]["securitySchemes"]
        domains = document("registry/proof-context-registry.json")["domain_separations"]
        payload = document("schemas/event-payload.schema.json")["$defs"]["device_authorize_payload"]
        cert = document("schemas/endpoint-auth-bundle.schema.json")["$defs"]["endpoint_capability_certificate"]

        def errors():
            return list(authentication_errors(ops, schemes, domains, payload, cert, inventory))

        self.assertFalse(errors())
        status = next(op for op in ops if op["operation"].endswith("erasure_request.resource.get.v1"))
        security = status["http_binding"]["security"][0]
        security.pop("DpopProof")
        self.assertTrue(errors())
        security["DpopProof"] = []
        self.assertFalse(errors())
        branches = inventory["device_authorize_payload"]
        branches["reconfirmation"]["./device_signature"] = {
            "copied_signature_source": "./endpoint_capability_certificate/candidate_pop_signature"}
        self.assertTrue(any("incomplete proof sources" in error for error in errors()))


# --- Suite section: test_duration_contract ---
"""NC-DURATION-001 fixed elapsed millisecond contract."""


import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

TEST_DURATION_CONTRACT_ROOT = Path(__file__).resolve().parents[3]
TEST_DURATION_CONTRACT_ARTIFACTS = TEST_DURATION_CONTRACT_ROOT / "spec/v1/artifacts"
SCHEMA_DIR = TEST_DURATION_CONTRACT_ARTIFACTS / "schemas"
TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER = 9007199254740991

sys.path.insert(0, str(TEST_DURATION_CONTRACT_ROOT))
from tools.artifact_lint import identity_and_authz as session_budget


def build_schema_registry() -> Registry:
    registry = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        resource = Resource.from_contents(doc)
        if "$id" in doc:
            registry = registry.with_resource(doc["$id"], resource)
        registry = registry.with_resource(path.name, resource)
    return registry


class DurationContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = build_schema_registry()

    def validator(self, schema_file: str, pointer: str = "") -> Draft202012Validator:
        doc = json.loads((SCHEMA_DIR / schema_file).read_text(encoding="utf-8"))
        ref = doc["$id"] + (f"#{pointer}" if pointer else "")
        return Draft202012Validator({"$ref": ref}, registry=self.registry)

    def test_grant_constraint_duration_fields_bounds_and_rejections(self) -> None:
        validator = self.validator("grant-constraint.schema.json")
        for key in ("max_duration_ms", "max_session_duration_ms"):
            for value, valid in ((0, True), (TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER, True), (-1, False), (1.5, False), (None, False)):
                self.assertEqual(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", key: value}), valid)
        self.assertFalse(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", "expires_after_ms": 1}))
        positive_fields = (
            "period_ms",
            "timeout_ms",
            "claim_max_age_ms",
            "key_rotation_period_ms",
            "max_key_age_ms",
        )
        for field in positive_fields:
            with self.subTest(field=field):
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 1}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 60000}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER}))
                for bad in (0, -1, 1.5, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT1H", "24h", True, None):
                    self.assertFalse(
                        validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: bad}),
                        f"{field}={bad!r} must be rejected",
                    )

        for field in ("max_duration_ms", "max_session_duration_ms"):
            with self.subTest(field=field):
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 0}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: 3600000}))
                self.assertTrue(validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER}))
                for bad in (-1, 0.5, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT1H", "1h"):
                    self.assertFalse(
                        validator.is_valid({"constraint_kind": "temporal", "effect": "allow", field: bad}),
                        f"{field}={bad!r} must be rejected",
                    )

        # Quota period_ms
        base_quota = {
            "constraint_kind": "quota",
            "constraint_subkind": "rate",
            "effect": "allow",
            "max_operation_count": 10,
            "constraint_scope": "per_actor",
        }
        self.assertTrue(validator.is_valid({**base_quota, "period_ms": 1}))
        self.assertTrue(validator.is_valid({**base_quota, "period_ms": 3600000}))
        for bad in (0, -1, 1.5, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT1H"):
            self.assertFalse(validator.is_valid({**base_quota, "period_ms": bad}))

        # Message edit/redact windows
        edit_base = {
            "constraint_kind": "temporal",
            "constraint_subkind": "edit_window",
            "effect": "allow",
            "applies_to_actions": ["ak.message.revise.own"],
        }
        self.assertTrue(validator.is_valid({**edit_base, "message_edit_window_ms": 900000}))
        for bad in (0, -1, 1.5, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT15M"):
            self.assertFalse(validator.is_valid({**edit_base, "message_edit_window_ms": bad}))

        # Blob presign max ttl ms (1000..3600000)
        self.assertTrue(validator.is_valid({"constraint_kind": "quota", "constraint_subkind": "resource", "effect": "allow", "blob_presign_max_ttl_ms": 1000}))
        self.assertTrue(validator.is_valid({"constraint_kind": "quota", "constraint_subkind": "resource", "effect": "allow", "blob_presign_max_ttl_ms": 3600000}))
        for bad in (0, 999, 3600001, -1, 1000.5, "PT5M"):
            self.assertFalse(validator.is_valid({"constraint_kind": "quota", "constraint_subkind": "resource", "effect": "allow", "blob_presign_max_ttl_ms": bad}))

        # Retired field names rejected
        retired = (
            ("max_duration", "PT1H"),
            ("max_session_duration", "PT1H"),
            ("expires_after", "PT1H"),
            ("message_edit_window", "PT15M"),
            ("message_redact_window", "PT24H"),
            ("period", "PT1H"),
            ("timeout", "PT72H"),
            ("claim_max_age", "PT24H"),
            ("key_rotation_period", "P7D"),
            ("max_key_age", "P30D"),
            ("blob_presign_max_ttl_seconds", 300),
        )
        for old_name, old_val in retired:
            self.assertFalse(
                validator.is_valid({"constraint_kind": "temporal", "effect": "allow", old_name: old_val}),
                f"retired field {old_name} must be rejected",
            )

    def test_join_policy_gates_fixed_ms_and_rejections(self) -> None:
        validator = self.validator("event-payload.schema.json", "/$defs/join_policy_gate")
        cooldown = {
            "gate_key": "g_cooldown",
            "kind": "cooldown",
            "min_interval_since_leave_ms": 3600000,
        }
        self.assertTrue(validator.is_valid(cooldown))
        self.assertTrue(validator.is_valid({**cooldown, "min_interval_since_leave_ms": 1}))
        self.assertTrue(validator.is_valid({**cooldown, "min_interval_since_leave_ms": TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER}))
        for bad in (0, -1, 1.5, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "P7D", "24h"):
            self.assertFalse(validator.is_valid({**cooldown, "min_interval_since_leave_ms": bad}))
        self.assertFalse(
            validator.is_valid({"gate_key": "g_cooldown", "kind": "cooldown", "min_interval_since_leave": "P7D"})
        )

        challenge = {
            "gate_key": "g_challenge",
            "kind": "challenge_response",
            "provider_did": "did:web:captcha.example",
            "challenge_kinds": ["captcha"],
            "max_proof_age_ms": 300000,
        }
        self.assertTrue(validator.is_valid(challenge))
        for bad in (0, -1, 1.5, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1, "P", "PT", "P1M", "P1Y", "PT5M"):
            self.assertFalse(validator.is_valid({**challenge, "max_proof_age_ms": bad}))
        self.assertFalse(
            validator.is_valid({**{k: v for k, v in challenge.items() if k != "max_proof_age_ms"}, "max_proof_age": "PT5M"})
        )

    def test_nullable_freshness_profile_and_domain_bounds(self) -> None:
        validator = self.validator("did-binding-contracts.schema.json", "/$defs/freshness_profile")
        base = {
            "freshness_profile": "ak.did_freshness.test.v1",
            "freshness_risk_tier": "high",
            "did_method_selector": ["*"],
            "fresh_for_ms": 300000,
            "hard_ttl_ms": 3600000,
        }
        for tier in ("low", "medium", "high"):
            self.assertTrue(validator.is_valid({**base, "freshness_risk_tier": tier}))
        self.assertFalse(validator.is_valid({**base, "freshness_risk_tier": "critical"}))
        self.assertTrue(validator.is_valid({**base, "fresh_for_ms": None, "hard_ttl_ms": None}))
        self.assertFalse(validator.is_valid({**base, "fresh_for_ms": 999}))
        self.assertFalse(validator.is_valid({**base, "fresh_for_ms": 0}))
        self.assertFalse(validator.is_valid({**base, "fresh_for_ms": TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER + 1}))

    def test_deadline_boundaries_and_overflow(self) -> None:
        anchor = "2026-10-19T10:00:00.000Z"
        duration_ms = 60000
        # Before deadline
        self.assertEqual(
            session_budget.interval(anchor, duration_ms, {"trusted": True, "earliest": "2026-10-19T10:00:59.999Z", "latest": "2026-10-19T10:00:59.999Z"}),
            "match",
        )
        # At deadline (exclusive)
        self.assertEqual(
            session_budget.interval(anchor, duration_ms, {"trusted": True, "earliest": "2026-10-19T10:01:00.000Z", "latest": "2026-10-19T10:01:00.000Z"}),
            "no_match",
        )
        # After deadline
        self.assertEqual(
            session_budget.interval(anchor, duration_ms, {"trusted": True, "earliest": "2026-10-19T10:01:00.001Z", "latest": "2026-10-19T10:01:00.001Z"}),
            "no_match",
        )
        # Overflow yields unknown
        self.assertEqual(
            session_budget.interval(anchor, TEST_DURATION_CONTRACT_MAX_SAFE_INTEGER, {"trusted": True, "earliest": "2026-10-19T10:00:30.000Z", "latest": "2026-10-19T10:00:30.000Z"}),
            "unknown",
        )

    def test_calendar_and_external_protocol_contracts_unchanged(self) -> None:
        # Calendar recurrence still uses calendar interval / nth_of_period
        rec_validator = self.validator("calendar-event.schema.json", "/$defs/recurrence")
        self.assertTrue(rec_validator.is_valid({"frequency": "monthly", "interval": 1, "by_day": [{"day": "mo", "nth_of_period": 1}]}))

        # Grant constraint recurrence still accepts calendar window_start/window_end
        gc_validator = self.validator("grant-constraint.schema.json")
        self.assertTrue(
            gc_validator.is_valid({
                "constraint_kind": "temporal",
                "effect": "allow",
                "recurrence": {"frequency": "weekly", "days": ["mon"], "window_start": "09:00", "window_end": "17:00", "timezone": "UTC"},
            })
        )

        self.assertFalse(gc_validator.is_valid({
            "constraint_kind": "temporal",
            "effect": "allow",
            "recurrence": {"frequency": "weekly", "days_of_week": ["mon"]},
        }))

        # RFC 9421 and DPoP external protocol freshness metadata intact in contract-registry.json
        registry = json.loads((TEST_DURATION_CONTRACT_ARTIFACTS / "registry/contract-registry.json").read_text(encoding="utf-8"))
        profiles = registry["http_signature_contract_registry"]["freshness_profiles"]
        rfc9421 = next(p for p in profiles if p["freshness_profile"] == "ak.http_signature.freshness.v1")
        self.assertEqual(rfc9421["max_signature_lifetime_seconds"], 300)
        self.assertEqual(rfc9421["created_skew_seconds"], 30)
        dpop = next(p for p in profiles if p["freshness_profile"] == "ak.dpop.freshness.v1")
        self.assertEqual(dpop["iat_past_seconds"], 30)
        self.assertEqual(dpop["iat_future_seconds"], 30)
        self.assertEqual(dpop["jti_retention_seconds"], 60)

        # Invite receive policy count fields intact
        irp_validator = self.validator("invite-receive-policy.schema.json", "/$defs/receive_policy_constraints")
        self.assertTrue(
            irp_validator.is_valid({
                "new_source_quota": {
                    "window_ms": 86400000,
                    "default_source_count_per_window": 3,
                    "max_source_count_per_window": 10,
                    "retention_ms": 2592000000,
                    "default_source_count_per_retention": 30,
                    "max_source_count_per_retention": 200,
                }
            })
        )


# --- Suite section: test_endpoint_auth ---
"""UAA protocol model. Synthetic identity inputs, real Ed25519 transcripts."""
from copy import deepcopy
from datetime import datetime, timedelta
from hashlib import sha256
from base64 import urlsafe_b64decode, urlsafe_b64encode
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from tools.checks.check_contact_round_kat import decode_did_key_ed25519_raw32
from tools.generators.lib.transcript import canonical
from tools.tests.contracts.test_event_acceptance import document, ART


def digest(item):
    return "sha256:" + sha256(canonical(item)).hexdigest()


def message(domain, obj):
    if domain == "capability_candidate_pop":
        obj = {k: obj[k] for k in ("account_id", "device_generation", "endpoint_subject", "candidate_issued_at")}
    return ("ak.endpoint_auth." + domain + ".v1\n").encode() + canonical(obj)


def public(encoded):
    return Ed25519PublicKey.from_public_bytes(urlsafe_b64decode(encoded + "="))


def check(condition):
    if not condition:
        raise ValueError("endpoint authorization rejected")


def verify_path(anchor, path, when, revoked=()):
    check(len(path) <= 2)
    issuer, key = anchor["anchor_device_id"], anchor["anchor_signing_key"]
    window = None
    for depth, cert in enumerate(path, 1):
        body = dict(cert)
        issuer_sig = body.pop("issuer_signature")
        public(key).verify(urlsafe_b64decode(issuer_sig + "=="), message("endpoint_capability_cert", body))
        pop = body.pop("candidate_pop_signature")
        target = body["endpoint_subject"]
        key = target["signing_key"]
        public(key).verify(urlsafe_b64decode(pop + "=="), message("capability_candidate_pop", body))
        check(body["delegation_depth"] == depth and issuer == body["issuer_device_id"])
        check(issuer not in revoked and target.get("device_id") not in revoked)
        check(all(body[k] == anchor[k] for k in ("account_id", "device_generation")))
        start, end = (datetime.fromisoformat(body[k]) for k in ("not_before", "expires_at"))
        check(start <= when < end)
        check(end - start <= timedelta(days=1 if target["kind"] == "ephemeral_session" else 90))
        check(window is None or window[0] <= start < end <= window[1])
        window = start, end
        if depth < len(path):
            check(target["kind"] == "human_device")
            issuer = target["device_id"]
    return key


def check_policy(old, new, method, votes, known_revision, known_digest):
    check(old["policy_revision"] >= known_revision)
    if old["policy_revision"] == known_revision:
        check(digest(old) == known_digest)
    check(new["previous_policy_digest"] == digest(old))
    check(new["policy"]["policy_revision"] > old["policy_revision"])
    allowed = {entry["kind"]: entry for entry in old["methods"]}
    check(method in allowed)
    if method == "device_quorum":
        rule = allowed[method]
        check(set(votes) <= set(rule["member_ids"]))
        check(len(set(votes)) == len(votes) >= rule["min_device_count"])


def check_leaf(entry, expected, actual, key, bound_id, verified_id, prior_generation, generation):
    check(entry in {"genesis", "add", "update", "commit", "external"})
    check(expected == actual and actual[1] != "ephemeral_session")
    check(actual[3] == key and bound_id == verified_id)
    if entry == "external":
        check(generation > prior_generation)


def check_commit(previous_time, committed_at, position, fence, trusted_key, fact_key):
    check(committed_at >= previous_time and trusted_key == fact_key)
    check(fence is None or position < fence)


class EndpointAuthTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = document("fixtures/crypto-signature-fixture.json")["transcript_kats"]
        cls.cases = {k.split(".")[2]: v for k, v in cases.items() if k.startswith("ak.endpoint_auth.")}
        cls.anchor = cls.cases["account_generation_cert"]["carrier"]
        cls.cap = cls.cases["endpoint_capability_cert"]["carrier"]
        cls.now = datetime.fromisoformat(cls.cap["not_before"])
        cls.subject = cls.cap["endpoint_subject"]

    def test_republication_approval_has_independent_closed_transcript(self):
        kat = self.cases["recovery_policy_republication_device_approval"]
        carrier = deepcopy(kat["carrier"])
        witness = carrier["republication_device_approval"]
        self.assertEqual(set(witness), {"approver_device_id", "capability_path", "signature"})
        self.assertEqual(urlsafe_b64decode(witness.pop("signature") + "==").hex(), kat["signature_hex"])
        carrier["authority_proof"].pop("signatures")
        transcript = message("recovery_policy_republication_device_approval", carrier)
        self.assertEqual(sha256(transcript).hexdigest(), kat["input_sha256"])
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(kat["public_key_hex"]))
        signature = bytes.fromhex(kat["signature_hex"])
        key.verify(signature, transcript)
        with self.assertRaises(InvalidSignature):
            key.verify(signature, message("recovery_policy_cert", carrier))

    def test_recovery_service_selector_and_historical_rotation(self):
        # Synthetic native-method history with independently pinned service roots.
        old, current, host = [Ed25519PrivateKey.from_private_bytes(bytes([k])*32) for k in (1, 2, 3)]
        kid = "did:webvh:Scid:recovery.example#authorize"
        sid = "ak:did_core:webvh:Scid"
        audience = "recovery:account"
        policy = [(sid, audience, kid)]
        history = [(1, 8, old.public_key()), (8, 30, current.public_key())]
        proof = dict(method="trusted_recovery_service", signer_kids=[kid],
                     recovery_service_audience=audience, device_witnesses=[])
        cert = dict(issued_at=7, authority_proof=proof)
        transcript = message("account_generation_cert", cert)
        sig = old.sign(transcript)

        def verify(entries, candidate, signature, resolutions):
            signer, = candidate["authority_proof"]["signer_kids"]
            projected = "ak:did_core:webvh:" + signer.split(":")[2]
            check(len(set(row[2] for row in entries)) == len(entries))
            check((projected, candidate["authority_proof"]["recovery_service_audience"], signer) in entries)
            check(list(resolutions) == [projected])
            cut = candidate["issued_at"]
            key, = [key for start, end, key in resolutions[projected] if start <= cut < end]
            key.verify(signature, message("account_generation_cert", candidate))

        verify(policy, cert, sig, {sid: history})
        for bad in [policy + [(sid, "other", kid)], [("ak:did_core:webvh:Other", audience, kid)],
                    [(sid, "other", kid)]]:
            with self.assertRaises(ValueError):
                verify(bad, cert, sig, {sid: history})
        for bad in [{}, {sid: history[1:]}, {sid: history, "unused": history}]:
            with self.assertRaises(ValueError):
                verify(policy, cert, sig, bad)
        for forged in [current.sign(transcript), host.sign(transcript)]:
            with self.assertRaises(InvalidSignature):
                verify(policy, cert, forged, {sid: history})
        altered = dict(cert, authority_proof=dict(proof, recovery_service_audience="other"))
        with self.assertRaises(InvalidSignature):
            verify([(sid, "other", kid)], altered, sig, {sid: history})

    def test_full_signature_binding(self):
        for domain, case in self.cases.items():
            cert = deepcopy(case["carrier"])
            if domain == "generation_anchor_pop":
                del cert["authority_proof"]
                signature = cert.pop("anchor_device_pop_signature")
            elif domain == "capability_candidate_pop":
                del cert["issuer_signature"]
                signature = cert.pop("candidate_pop_signature")
            elif domain == "reconfirmation_holder":
                signature = cert.pop("holder_signature")
            elif domain == "endpoint_capability_cert":
                signature = cert.pop("issuer_signature")
            elif domain == "recovery_policy_republication_device_approval":
                signature = cert["republication_device_approval"].pop("signature")
                cert["authority_proof"].pop("signatures")
            else:
                signature, = cert["authority_proof"].pop("signatures")
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(case["public_key_hex"]))
            raw = urlsafe_b64decode(signature + "==")
            key.verify(raw, message(domain, cert))
            with self.assertRaises(InvalidSignature):
                key.verify(raw, message(domain, dict(cert, device_generation=9)))

    def test_frozen_candidate_and_exchange_boundaries(self):
        candidate = {
            k: self.cap[k]
            for k in ("account_id", "device_generation", "endpoint_subject", "candidate_issued_at")
        }
        schemas = [document(path) for path in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in schemas)
        base = "https://arkret.org/v1/schemas/endpoint-auth-bundle.schema.json#/$defs/"
        self.assertNotIn(
            "endpoint_capability_proposal",
            document("schemas/endpoint-auth-bundle.schema.json")["$defs"],
        )
        validator = Draft202012Validator({"$ref": base + "endpoint_capability_candidate_pop_input"}, registry=registry)
        validator.validate(candidate)
        self.assertEqual(len(candidate), 4)
        self.assertFalse(validator.is_valid(self.cap))
        legacy_proposal = {k: v for k, v in self.cap.items() if k not in ("issuer_signature", "candidate_pop_signature")}
        self.assertFalse(validator.is_valid(legacy_proposal))
        for k in candidate:
            self.assertFalse(validator.is_valid({f: v for f, v in candidate.items() if f != k}))
        public_key = public(self.subject["signing_key"])
        signature = urlsafe_b64decode(self.cap["candidate_pop_signature"] + "==")

        def accept(item, received, accepted, parent_expires=None, flow_expires=None):
            start = datetime.fromisoformat(item["not_before"])
            issued = datetime.fromisoformat(item["candidate_issued_at"])
            check(issued <= received + timedelta(seconds=60))
            ceilings = [issued + timedelta(seconds=900), datetime.fromisoformat(item["expires_at"])]
            if parent_expires is not None:
                ceilings.append(parent_expires)
            if flow_expires is not None:
                ceilings.append(flow_expires)
            check(start <= accepted < min(ceilings))
            public_key.verify(signature, message("capability_candidate_pop", item))

        accept(self.cap, self.now - timedelta(seconds=60), self.now + timedelta(milliseconds=899999))
        accept(
            self.cap,
            self.now,
            self.now + timedelta(seconds=10),
            parent_expires=self.now + timedelta(seconds=20),
            flow_expires=self.now + timedelta(seconds=15),
        )
        for received, accepted in ((-61, 1), (0, 900), (0, 901), (-10, -1)):
            with self.assertRaises(ValueError):
                accept(self.cap, self.now + timedelta(seconds=received), self.now + timedelta(seconds=accepted))
        with self.assertRaises(ValueError):
            accept(self.cap, self.now, self.now + timedelta(seconds=20), parent_expires=self.now + timedelta(seconds=20))
        with self.assertRaises(ValueError):
            accept(self.cap, self.now, self.now + timedelta(seconds=15), flow_expires=self.now + timedelta(seconds=15))
        # Only the issuer chooses the delegation path and certificate window.
        accept(dict(self.cap, issuer_device_id="other", delegation_depth=2), self.now, self.now)
        for field in ("account_id", "device_generation", "endpoint_subject"):
            with self.assertRaises(InvalidSignature):
                accept({**self.cap, field: "replaced"}, self.now, self.now)
        # Algorithms MUST be pre-sorted before signing and verified directly without re-sorting.
        unsorted_subject = deepcopy(self.subject)
        unsorted_subject["algorithms"] = ["x-b", "x-a"]
        with self.assertRaises(InvalidSignature):
            accept({**self.cap, "endpoint_subject": unsorted_subject}, self.now, self.now)
        holder = self.cases["reconfirmation_holder"]["carrier"]
        validator = Draft202012Validator({"$ref": base + "endpoint_reconfirmation_exchange_request_body"}, registry=registry)
        validator.validate(holder)
        returned = dict(holder, candidate_digest=digest(candidate), candidate_pop_signature=self.cap["candidate_pop_signature"])
        validator.validate(returned)
        response = Draft202012Validator({"$ref": base + "endpoint_reconfirmation_response_body"}, registry=registry)
        self.assertTrue(any(e.validator == "additionalProperties" for e in response.iter_errors({"candidate_digest": digest(candidate)})))
        for field in ("candidate_digest", "candidate_pop_signature"):
            self.assertFalse(validator.is_valid({k: v for k, v in returned.items() if k != field}))
        with self.assertRaises(InvalidSignature):
            public_key.verify(urlsafe_b64decode(returned.pop("holder_signature") + "=="),
                              message("reconfirmation_holder", returned))

    def test_delegation_and_expiry(self):
        key = verify_path(self.anchor, [self.cap], self.now)
        check(key == self.subject["signing_key"])
        with self.assertRaises(ValueError):
            verify_path(self.anchor, [self.cap], datetime.fromisoformat(self.cap["expires_at"]))
        with self.assertRaises(InvalidSignature):
            verify_path(self.anchor, [dict(self.cap, device_generation=2)], self.now)
        child = deepcopy(self.cap)
        child.update(delegation_depth=2, issuer_device_id=self.subject["device_id"])
        child["endpoint_subject"].update(device_id=self.subject["device_id"][:-1] + "3",
                                         signing_key=self.anchor["anchor_signing_key"])
        def sign(seed, domain, obj):
            sk = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
            return urlsafe_b64encode(sk.sign(message(domain, obj))).rstrip(b"=").decode()
        del child["issuer_signature"], child["candidate_pop_signature"]
        child["candidate_pop_signature"] = sign(2, "capability_candidate_pop", child)
        child["issuer_signature"] = sign(3, "endpoint_capability_cert", child)
        path = [self.cap, child]
        verify_path(self.anchor, path, self.now)
        with self.assertRaises(ValueError):
            verify_path(self.anchor, path, self.now, {self.subject["device_id"]})
        for kind in ("human_device", "owned_agent_runtime"):
            with self.assertRaises(ValueError):
                verify_path(self.anchor, path + [{"endpoint_subject": {"kind": kind}}], self.now)

    def test_policy_rollback_quorum_and_same_revision_fork(self):
        initial = self.anchor["initial_recovery_policy"]
        update = self.cases["recovery_policy_cert"]["carrier"]
        check_policy(initial, update, "did_root", [], 1, digest(initial))
        restrictive = dict(initial, methods=[dict(kind="device_quorum", min_device_count=2,
                                                   member_ids=["a", "b", "c"])])
        proposed = dict(update, previous_policy_digest=digest(restrictive))
        check_policy(restrictive, proposed, "device_quorum", ["a", "c"], 1, digest(restrictive))
        for method, votes, version, known in [
            ("did_root", [], 1, restrictive), ("recovery_unlock", [], 1, restrictive),
            ("trusted_recovery_service", [], 1, restrictive), ("device_quorum", ["a", "a"], 1, restrictive),
            ("device_quorum", ["a", "b"], 2, restrictive), ("device_quorum", ["a", "b"], 1, initial)
        ]:
            with self.assertRaises(ValueError):
                check_policy(restrictive, proposed, method, votes, version, digest(known))

    def test_five_leaf_paths(self):
        key = verify_path(self.anchor, [self.cap], self.now)
        actor = (self.anchor["account_id"], "human_device", self.subject["device_id"], key)
        for path in ("genesis", "add", "update", "commit", "external"):
            check_leaf(path, actor, actor, key, "a", "a", 1, 2)
            for other, binding in [(actor, "b"), (("other", *actor[1:]), "a"),
                                   ((*actor[:3], "untrusted"), "a"),
                                   ((actor[0], "owned_agent_runtime", *actor[2:]), "a")]:
                with self.assertRaises(ValueError):
                    check_leaf(path, actor, other, key, binding, "a", 1, 2)

    def test_history_and_known_fence(self):
        check_commit(1, 2, 4, 5, "original", "original")
        for time, pos, key in [(0, 4, "original"), (2, 5, "original"), (2, 3, "forged")]:
            with self.assertRaises(ValueError):
                check_commit(1, time, pos, 5, "original", key)

    def test_wire_fact_requires_bundle(self):
        schemas = [document(path) for path in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in schemas)
        uri = "https://arkret.org/v1/schemas/authority-commit-operations.schema.json#/$defs/account_device_historical_signer_fact"
        validator = Draft202012Validator({"$ref": uri}, registry=registry)
        fact = document("fixtures/signer-key-historical-coordinate-fixture.json")[
            "foreign_human_historical_signer_delivery"]["crypto_transcript"]["fact"]
        validator.validate(fact)
        del fact["endpoint_bundle_ref"]
        self.assertFalse(validator.is_valid(fact))

    def test_three_successive_recoveries_and_missing_prefix(self):
        from tools.generators.lib.realm_actor_contract import native_recovery_fixture, verify_native_recovery
        from tools.generators.lib.realm_actor_contract import station_resolution

        # Use a real fixture log, including its genesis SCID and witness signatures.
        history = native_recovery_fixture(seed_offset=20, station_endpoint="https://governor.example/")
        history["log_entries"] = history["log_entries"][:1]
        history["witness_records"] = history["witness_records"][:1]
        verify_native_recovery(history)
        evidence = station_resolution(history)["method_history_evidence"]
        root = Ed25519PrivateKey.from_private_bytes(bytes([90]) * 32)
        account = dict(self.anchor["account_id"], principal_id="ak:did_core:webvh:" + history["scid"])
        method = history["log_entries"][0]["parameters"]["updateKeys"][0]
        kid = "did:key:" + method + "#" + method

        def sign(sk, domain, body):
            return urlsafe_b64encode(sk.sign(message(domain, body))).rstrip(b"=").decode()

        entries = []
        for g in range(1, 5):
            sk = Ed25519PrivateKey.from_private_bytes(bytes([g + 10]) * 32)
            cert = deepcopy(self.anchor)
            del cert["authority_proof"], cert["anchor_device_pop_signature"]
            cert.update(account_id=account, device_generation=g,
                        anchor_device_id=cert["anchor_device_id"][:-1] + str(g),
                        anchor_signing_key=urlsafe_b64encode(sk.public_key().public_bytes_raw()).rstrip(b"=").decode())
            if entries:
                previous = entries[-1]["certificate"]
                cert["previous_generation_cert_digest"] = digest(previous)
                cert["previous_policy_digest"] = digest(previous["initial_recovery_policy"])
            cert["anchor_device_pop_signature"] = sign(sk, "generation_anchor_pop", cert)
            cert["authority_proof"] = dict(method="did_root", signer_kids=[kid], device_witnesses=[])
            cert["authority_proof"]["signatures"] = [sign(root, "account_generation_cert", cert)]
            entries.append(dict(certificate=cert, policy_updates=[]))

        def replay(chain, known):
            prior = None
            for number, entry in enumerate(chain, 1):
                cert = entry["certificate"]
                check(cert["account_id"] == account and cert["device_generation"] == number)
                check(known.get(number, digest(cert)) == digest(cert))
                check(cert["previous_generation_cert_digest"] == (digest(prior) if prior else None))
                policy = prior["initial_recovery_policy"] if prior else None
                check(cert["previous_policy_digest"] == (digest(policy) if policy else None))
                if policy:
                    check({"kind": "did_root"} in policy["methods"])
                unsigned = deepcopy(cert)
                sig, = unsigned["authority_proof"].pop("signatures")
                check(unsigned["authority_proof"]["signer_kids"] == [kid])
                root.public_key().verify(urlsafe_b64decode(sig + "=="), message("account_generation_cert", unsigned))
                del unsigned["authority_proof"]
                pop = unsigned.pop("anchor_device_pop_signature")
                public(unsigned["anchor_signing_key"]).verify(urlsafe_b64decode(pop + "=="),
                                                           message("generation_anchor_pop", unsigned))
                prior = cert
            return prior

        schemas = [document(path) for path in (ART / "schemas").glob("*.schema.json")]
        registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in schemas)
        schema = document("schemas/endpoint-auth-bundle.schema.json")
        bundle = dict(account_id=account, did_webvh_control_proof=evidence, generation_entries=entries,
                      capability_certificates=[])
        Draft202012Validator(schema, registry=registry).validate(bundle)
        self.assertEqual(replay(entries, {})["device_generation"], 4)
        for missing in (entries[-1:], entries[:2] + entries[3:]):
            with self.assertRaises(ValueError):
                replay(missing, {})
        with self.assertRaises(ValueError):
            replay(entries, {2: digest(entries[0]["certificate"])})
        altered = deepcopy(entries)
        altered[-1]["certificate"]["initial_recovery_policy"]["custody_mode"] = "enterprise_custodial"
        with self.assertRaises(InvalidSignature):
            replay(altered, {})

    def test_offline_handover_needs_fresh_pop(self):
        # A new issuer can sign the old endpoint key but cannot reuse a generation-one PoP.
        new = dict(self.anchor, device_generation=2)
        cap = dict(self.cap, device_generation=2)
        del cap["issuer_signature"]
        issuer = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
        cap["issuer_signature"] = urlsafe_b64encode(
            issuer.sign(message("endpoint_capability_cert", cap))).rstrip(b"=").decode()
        with self.assertRaises(InvalidSignature):
            verify_path(new, [cap], self.now)
        del cap["issuer_signature"], cap["candidate_pop_signature"]
        device = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
        cap["candidate_pop_signature"] = urlsafe_b64encode(
            device.sign(message("capability_candidate_pop", cap))).rstrip(b"=").decode()
        cap["issuer_signature"] = urlsafe_b64encode(
            issuer.sign(message("endpoint_capability_cert", cap))).rstrip(b"=").decode()
        self.assertEqual(verify_path(new, [cap], self.now), self.subject["signing_key"])

    def test_finite_authorization_transitions(self):
        from tools.formal.endpoint_auth import explore_authorization

        states = explore_authorization()
        self.assertTrue(any(s.generation == 4 and s.revision == 3 and s.frozen for s in states))
        self.assertTrue(any(s.generation == 4 and not s.pending and not s.revoked for s in states))


class AdmissionProjectionTests(unittest.TestCase):
    def test_admission_and_snapshot_conditions(self):
        from tools.pipeline.device_authorization import BRANCHES
        payload = document("schemas/event-payload.schema.json")["$defs"]["device_authorize_payload"]
        state = document("schemas/current-state.schema.json")["$defs"]
        retained = state["device_authorization_value"]
        self.assertNotIn("applet_id", retained["properties"])
        self.assertEqual(len(BRANCHES), 4)
        for kind, (_, _, required, transient) in BRANCHES.items():
            for model in (payload, retained):
                with self.subTest(kind=kind, snapshot=model is not payload):
                    rule, = (r["then"] for r in model["allOf"]
                             if r["if"]["properties"]["authorization_binding_kind"]["const"] == kind)
                    self.assertNotIn("device_signature", model["required"])
                    self.assertEqual("device_signature" in rule["required"], kind == "accepted_device")
                    expected = required + (transient if model is payload else ())
                    self.assertEqual(set(rule["required"]), set(expected))
                    self.assertTrue(set(expected) <= model["properties"].keys())
                    validation = Draft202012Validator({k: v for k, v in rule.items() if k != "properties"})
                    valid = dict.fromkeys(expected, True)
                    self.assertTrue(validation.is_valid(valid))
                    for key in expected:
                        self.assertFalse(validation.is_valid({k: v for k, v in valid.items() if k != key}))
                    for key in ("endpoint_capability_certificate", "account_generation_certificate",
                                "recovery_session_id", "pairing_proof_context", "applet_id"):
                        if key in model["properties"] and key not in expected:
                            self.assertFalse(validation.is_valid(dict(valid, **{key: True})))

    def test_registration_certificate_original_signatures_and_fields(self):
        fixture = document("fixtures/pcr-genesis-fixture.json")
        payload = fixture["founding_authorize"]["payload"]
        cert = deepcopy(payload["account_generation_certificate"])
        self.assertEqual(cert["account_id"], fixture["initial_recovery_policy"]["account_id"])
        self.assertEqual(cert["anchor_device_id"], payload["device_id"])
        self.assertEqual(cert["anchor_algorithms"], payload["algorithms"])
        self.assertEqual(cert["device_generation"], 1)
        method = fixture["principal_registration_anchor_evidence"]["derivations"]["root_verification_method"]
        self.assertEqual(cert["authority_proof"]["signer_kids"], [method])
        _, root_key = decode_did_key_ed25519_raw32(method.split("#", 1)[0])
        signature, = cert["authority_proof"].pop("signatures")
        Ed25519PublicKey.from_public_bytes(root_key).verify(
            urlsafe_b64decode(signature + "=="), message("account_generation_cert", cert))
        del cert["authority_proof"]
        pop = cert.pop("anchor_device_pop_signature")
        public(cert["anchor_signing_key"]).verify(
            urlsafe_b64decode(pop + "=="), message("generation_anchor_pop", cert))


# --- Suite section: test_error_outcomes ---
"""Client-observable recovery decisions, status derivation, and installation-isolated call sequences."""


import copy
import json
import unittest
from pathlib import Path

from tools.artifact_lint.foundation import compile_outcomes, select_recovery

TEST_ERROR_OUTCOMES_ROOT = Path(__file__).resolve().parents[3]
REGISTRY_ROOT = TEST_ERROR_OUTCOMES_ROOT / "spec/v1/artifacts/registry"


def simulate_push_unregister_sequence(
    rows: list[dict],
    server_outcome: str,
    local_disable_intent_active: bool = True,
    second_attempt_conflicts: bool = False,
) -> tuple[tuple[str, ...], str, int]:
    """Return (call_sequence, target_registration_or_object, write_side_effect_count)."""
    original_reg = "reg_A"
    calls = [f"unregister({original_reg}@rev1)"]
    request = {"push_registration_handle": original_reg, "event": {"revision": "1"}}
    if server_outcome == "settled_204":
        return (tuple(calls), original_reg, 0)
    if server_outcome == "inflight_handoff_continue_A":
        # Successor B exists, A revocation is still in flight at gateway: server continues A only and returns 204.
        return (tuple(calls), original_reg, 1)
    if server_outcome == "transport_timeout":
        # Transport loss has no Problem; replay exact signed request for A, never re-sign on higher revision.
        calls.append(f"replay_exact({original_reg}@rev1)")
        return (tuple(calls), original_reg, 1)
    assert server_outcome == "active_same_installation_409"
    action = select_recovery(
        rows,
        "ak.edge.push.device_registration.command.unregister.v1",
        "session_grant",
        409,
        "cas_conflict",
        None,
        request,
        {"current_revision": "2"},
        0,
    )
    if action != "resync_state_and_rebase" or not local_disable_intent_active:
        return (tuple(calls), original_reg, 0)
    calls.append(f"resign_unregister({original_reg}@rev2)")
    if second_attempt_conflicts:
        retry_action = select_recovery(
            rows,
            "ak.edge.push.device_registration.command.unregister.v1",
            "session_grant",
            409,
            "cas_conflict",
            None,
            request,
            {"current_revision": "3"},
            1,
        )
        assert retry_action is None
        return (tuple(calls), original_reg, 0)
    return (tuple(calls), original_reg, 1)


class OutcomeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mapping = json.loads((REGISTRY_ROOT / "operations-error-mapping.json").read_text(encoding="utf-8"))
        self.registry = json.loads((REGISTRY_ROOT / "error-code-registry.json").read_text(encoding="utf-8"))
        self.rows = compile_outcomes(self.mapping, self.registry)

    def test_backup_switch_inventory_limits_are_recoverable_not_query_limits(self) -> None:
        reasons = {r["code"]: r for r in self.registry["reason_codes"]}
        operations = {r["operation"]: r for r in self.mapping["operations"]}
        inventory = ("superseded_series_limit_exceeded", "backup_revision_stale")
        for code in inventory:
            reason = reasons[code]
            self.assertEqual((reason["problem_code"], reason["response_status"], reason["default_recovery_class"]),
                             ("failed_precondition", 409, "resync_state_and_rebase"))
            self.assertIn("event_envelope", reason["applies_to"])
            for mode in ("self", "peer"):
                self.assertIn(code, operations[f"ak.{mode}.events.command.submit.v1"]["operation_specific"])
        query = reasons["limit_exceeded"]
        self.assertEqual((query["problem_code"], query["response_status"], query["default_recovery_class"]),
                         ("payload_too_large", 413, "fail_terminal_no_retry"))

    def test_codes_and_reason_codes_are_disjoint(self) -> None:
        codes = {r["code"] for r in self.registry["codes"]}
        reasons = {r["code"] for r in self.registry["reason_codes"]}
        self.assertEqual(codes & reasons, set())

    def test_internal_branch_cannot_disambiguate_conflicting_actions(self) -> None:
        mutated = copy.deepcopy(self.mapping)
        extra = dict(mutated["error_outcomes"][0], auth_branch="hidden", recovery_class="conflicting_action")
        mutated["error_outcomes"].append(extra)
        with self.assertRaisesRegex(ValueError, "unregistered recovery_class"):
            compile_outcomes(mutated, self.registry)

    def test_anti_enumerating_internal_conditions_project_to_single_action(self) -> None:
        recover_404 = [
            r
            for r in self.rows
            if r["operation"] == "ak.gate.account.erasure_request.command.recover.v1"
            and r["error_code"] == "not_found"
        ]
        self.assertEqual(len(recover_404), 1)
        self.assertEqual(recover_404[0]["recovery_class"], "fail_terminal_no_retry")
        self.assertEqual(
            select_recovery(
                self.rows,
                "ak.gate.account.erasure_request.command.recover.v1",
                "none",
                404,
                "not_found",
                None,
                {"request_id": "ak:erasure_request:0198ff00-0000-7000-8000-000000000001"},
                {},
                0,
            ),
            "fail_terminal_no_retry",
        )

    def test_status_context_derives_401_vs_403_and_rejects_bad_context(self) -> None:
        viewer_locked = next(
            r
            for r in self.rows
            if r["operation"] == "ak.self.account.read.viewer.v1" and r["reason_code"] == "account_locked"
        )
        issue_locked = next(
            r
            for r in self.rows
            if r["operation"] == "ak.gate.account.session_grant.command.issue.v1"
            and r["reason_code"] == "account_locked"
        )
        self.assertEqual(viewer_locked["http_status"], 401)
        self.assertEqual(issue_locked["http_status"], 403)

        bad = copy.deepcopy(self.mapping)
        for row in bad["error_outcomes"]:
            if row["reason_code"] == "account_locked":
                row["status_context"] = "default"
                break
        with self.assertRaisesRegex(ValueError, "status_context"):
            compile_outcomes(bad, self.registry)

    def test_explicit_null_reason_code_is_rejected(self) -> None:
        self.assertIsNone(
            select_recovery(
                self.rows,
                "ak.edge.push.device_registration.command.register.v1",
                "session_grant",
                409,
                "cas_conflict",
                None,
                {"request_id": "req_1", "event": {}},
                {"current_revision": "1", "reason_code": None},
                0,
            )
        )

    def test_preserve_original_installation_and_three_state_sequences(self) -> None:
        args = (
            self.rows,
            "ak.edge.push.device_registration.command.unregister.v1",
            "session_grant",
            409,
            "cas_conflict",
            None,
        )
        request = {"push_registration_handle": "original", "event": {}}
        response = {"current_revision": "0"}
        self.assertEqual(select_recovery(*args, request, response, 0), "resync_state_and_rebase")
        self.assertIsNone(select_recovery(*args, request, response, 1))
        self.assertIsNone(select_recovery(*args, request, {}, 0))
        self.assertIsNone(select_recovery(*args, {"event": {}}, dict(response, registration_id="other"), 0))

        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "settled_204"),
            (("unregister(reg_A@rev1)",), "reg_A", 0),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "inflight_handoff_continue_A"),
            (("unregister(reg_A@rev1)",), "reg_A", 1),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "transport_timeout"),
            (("unregister(reg_A@rev1)", "replay_exact(reg_A@rev1)"), "reg_A", 1),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(self.rows, "active_same_installation_409"),
            (("unregister(reg_A@rev1)", "resign_unregister(reg_A@rev2)"), "reg_A", 1),
        )
        self.assertEqual(
            simulate_push_unregister_sequence(
                self.rows, "active_same_installation_409", second_attempt_conflicts=True
            ),
            (("unregister(reg_A@rev1)", "resign_unregister(reg_A@rev2)"), "reg_A", 0),
        )

    def test_account_data_read_or_merge_and_single_retry_cap(self) -> None:
        args = (
            self.rows,
            "ak.self.actor_private_events.command.submit.v1",
            "session_grant",
            409,
            "cas_conflict",
            None,
            {"kind": "ak.account_data.set", "payload": {}},
        )
        response = {"account_data_key": "key", "current_revision": "1"}
        self.assertEqual(
            select_recovery(*args, response, 0),
            "resync_state_and_rebase",
        )
        self.assertIsNone(select_recovery(*args, response, 1))
        self.assertIsNone(select_recovery(*args, dict(response, current_entry=None), 0))
        self.assertEqual(
            select_recovery(*args, dict(response, current_entry={"value": 1}), 0),
            "resync_state_and_rebase",
        )

    def test_recovery_completion_pop_replacement_vs_ordinary_401(self) -> None:
        op = "ak.gate.account.recovery_completion_grant.command.issue.v1"
        req = {
            "transaction_id": "ak:security_transaction:0198ff00-0000-7000-8000-000000000001",
            "accepted_device_possession_proof": {"signature": "sig"},
        }
        self.assertEqual(
            select_recovery(
                self.rows,
                op,
                "account_handoff",
                401,
                "unauthenticated",
                "proof_invalid",
                req,
                {"reason_code": "proof_invalid"},
                0,
            ),
            "reauthenticate_or_recover",
        )
        self.assertEqual(
            select_recovery(
                self.rows,
                op,
                "account_handoff",
                401,
                "unauthenticated",
                "reauthentication_required",
                req,
                {},
                0,
            ),
            "reauthenticate_or_recover",
        )

    def test_cursor_four_step_validation_priority_prose(self) -> None:
        prose = (TEST_ERROR_OUTCOMES_ROOT / "spec/v1/zh/sync/client-sync.md").read_text(encoding="utf-8")
        section = prose[prose.index("### 12.2 校验流程") : prose.index("### 12.2.1")]
        self.assertNotIn("invalid_cursor", section)
        idx_step1 = section.index("1. canonical wire syntax/schema")
        idx_invalid = section.index("cursor_invalid", idx_step1)
        idx_step2 = section.index("2. 语法合法后核对 wire `expires_at`", idx_invalid)
        idx_expired = section.index("cursor_expired", idx_step2)
        idx_step3 = section.index("3. 在本签发服务查找 `h`", idx_expired)
        idx_integrity = section.index("cursor_integrity_invalid", idx_step3)
        idx_step4 = section.index("4. 核对当前权限与历史覆盖后读取内部 progress", idx_integrity)
        self.assertTrue(idx_step1 < idx_invalid < idx_step2 < idx_expired < idx_step3 < idx_integrity < idx_step4)


# --- Suite section: test_fairness ---
"""Independent micro-graph oracle and replay regressions for fair pending executions."""
from dataclasses import replace
from random import Random
from unittest import TestCase

from tools.formal import (
    SEARCH_LIMIT,
    VERIFIED_NO_COUNTEREXAMPLE,
    Edge,
    FairLassoTrace,
    FiniteFailureTrace,
    search,
    verify_counterexample,
)

REQUEST = ("req", 0)


class Graph:
    def __init__(self, rows, weak=(), strong=(), pending_fn=None, safe_fn=None, terminal_fn=None):
        self.initial = rows[0][0]
        self.fairness = weak, strong
        self.pending_fn = pending_fn
        self.safe_fn = safe_fn
        self.terminal_fn = terminal_fn
        self.graph = {}
        for i, (source, action, target) in enumerate(rows):
            self.graph.setdefault(source, []).append(Edge(i, action, target))
            self.graph.setdefault(target, [])

    def edges(self, state):
        return self.graph[state]

    def enabled_actions(self, state):
        return {edge.action for edge in self.edges(state)}

    def pending(self, state, instance):
        if self.pending_fn is not None:
            return self.pending_fn(state, instance)
        return instance == REQUEST and state != "done"

    def terminal(self, state):
        if self.terminal_fn is not None:
            return self.terminal_fn(state)
        return state == "done"

    def safe(self, state):
        if self.safe_fn is not None:
            return self.safe_fn(state)
        return True


def oracle(model, instance=REQUEST):
    """Brute-force 2^|E| strongly-connected edge-subset oracle hard-gated to |V|<=6 and |E|<=12."""
    total_vertices = len(model.graph)
    total_edges = sum(len(edges) for edges in model.graph.values())
    if total_vertices > 6 or total_edges > 12:
        raise ValueError(f"micrograph limit exceeded: |V|={total_vertices}, |E|={total_edges}")
    reachable = {model.initial}
    for _ in range(total_vertices):
        reachable |= {e.target for s in reachable for e in model.edges(s)}
    pending_states = {s for s in reachable if model.pending(s, instance)}
    edges = [(s, e) for s in pending_states for e in model.edges(s) if e.target in pending_states]
    weak, strong = model.fairness
    for mask in range(1, 1 << len(edges)):
        support = [(s, e) for i, (s, e) in enumerate(edges) if mask & (1 << i)]
        states = {s for s, _ in support} | {e.target for _, e in support}
        taken = {e.action for _, e in support}
        if any(all(a in model.enabled_actions(s) for s in states) for a in set(weak) - taken):
            continue
        if any(any(a in model.enabled_actions(s) for s in states) for a in set(strong) - taken):
            continue
        for start in states:
            seen = {start}
            for _ in states:
                seen |= {e.target for s, e in support if s in seen}
            if seen != states:
                break
        else:
            return True
    return False


class FairnessTests(TestCase):
    def compare(self, graph, instance=REQUEST):
        result = search(graph, instance)
        self.assertEqual(oracle(graph, instance), isinstance(result, FairLassoTrace), graph.graph)
        if isinstance(result, FairLassoTrace):
            self.assertTrue(verify_counterexample(graph, result))
            other = ("req", 99)
            self.assertFalse(verify_counterexample(graph, replace(result, tracked_instance=other)))
            self.assertFalse(verify_counterexample(graph, replace(result, cycle=())))
            return result
        self.assertEqual(result, VERIFIED_NO_COUNTEREXAMPLE)
        return None

    def test_four_discriminating_graphs_and_unfair_walk_rejection(self):
        base = [("A", "go", "B"), ("B", "back", "A"), ("A", "finish", "done")]

        # Graph 1: mandatory disabling vertex B for weak fairness when finish has no internal edge.
        g1_weak = Graph(base + [("A", "idle", "A")], weak=("finish",))
        trace1 = self.compare(g1_weak)
        self.assertEqual(tuple(e.action for e in trace1.cycle), ("go", "back"))
        idle_edge = next(e for e in g1_weak.edges("A") if e.action == "idle")
        unfair_a_loop = FairLassoTrace(
            REQUEST, 0, (), (idle_edge,), g1_weak.fairness, (frozenset(g1_weak.enabled_actions("A")),)
        )
        self.assertFalse(verify_counterexample(g1_weak, unfair_a_loop))
        self.assertIsNone(self.compare(Graph(base + [("A", "idle", "A")], strong=("finish",))))

        # Graph 2: sub-SCC decomposition after removing S_bad={A}, fallback self-loop B->B.
        g2_strong = Graph(base + [("B", "idle", "B")], strong=("finish",))
        trace2 = self.compare(g2_strong)
        self.assertEqual(tuple(e.action for e in trace2.cycle), ("idle",))

        # Graph 3: non-elementary closed walk O->L->O->R->O and completing-b variant.
        oloro_rows = [("O", "a", "L"), ("L", "l", "O"), ("O", "b", "R"), ("R", "r", "O")]
        g3 = Graph(oloro_rows, strong=("a", "b"))
        trace3 = self.compare(g3)
        self.assertEqual(tuple(e.action for e in trace3.cycle), ("a", "l", "b", "r"))
        left_only = FairLassoTrace(
            REQUEST,
            0,
            (),
            (g3.edges("O")[0], g3.edges("L")[0]),
            g3.fairness,
            (frozenset(g3.enabled_actions("O")), frozenset(g3.enabled_actions("L"))),
        )
        self.assertFalse(verify_counterexample(g3, left_only))
        self.assertIsNone(self.compare(Graph(oloro_rows[:2] + [("O", "b", "done")], strong=("a", "b"))))

        # Graph 4: partial-SCC weak action w: A->B WITH internal edge + strong x: A->A.
        g4 = Graph([("A", "x", "A"), ("A", "w", "B"), ("B", "r", "A")], weak=("w",), strong=("x",))
        trace4 = self.compare(g4)
        self.assertCountEqual(tuple(e.action for e in trace4.cycle), ("x", "w", "r"))
        x_only = FairLassoTrace(
            REQUEST, 0, (), (g4.edges("A")[0],), g4.fairness, (frozenset(g4.enabled_actions("A")),)
        )
        self.assertFalse(verify_counterexample(g4, x_only))
        self.assertEqual(search(g4, REQUEST, limit=1), SEARCH_LIMIT)
        self.assertEqual(search(g4, REQUEST, limit=0), SEARCH_LIMIT)

    def test_unique_instance_activation_and_anti_reuse(self):
        # Distinct (request_id, instance_uid) across sequential creations: ("req", 0) settles, ("req", 1) loops.
        seq_rows = [
            ("boot", "create0", "p0"),
            ("p0", "settle0", "gap"),
            ("gap", "create1", "p1"),
            ("p1", "spin", "p1"),
        ]
        seq_graph = Graph(
            seq_rows,
            pending_fn=lambda s, inst: (inst == ("req", 0) and s == "p0") or (inst == ("req", 1) and s == "p1"),
            terminal_fn=lambda s: False,
        )
        self.assertIsNone(self.compare(seq_graph, ("req", 0)))
        trace_req1 = self.compare(seq_graph, ("req", 1))
        self.assertEqual(trace_req1.activation_step, 3)
        self.assertFalse(verify_counterexample(seq_graph, replace(trace_req1, activation_step=1)))

        # Illegal reuse of the same ("req", 0) after settlement (True -> False -> True) is rejected.
        reused_rows = [
            ("p0", "settle", "gap"),
            ("gap", "recreate_same_uid", "p0_again"),
            ("p0_again", "spin", "p0_again"),
        ]
        reused_graph = Graph(
            reused_rows,
            pending_fn=lambda s, inst: inst == REQUEST and s in ("p0", "p0_again"),
            terminal_fn=lambda s: False,
        )
        with self.assertRaisesRegex(ValueError, "reused tracked_instance"):
            search(reused_graph, REQUEST)
        forged_reuse = FairLassoTrace(
            REQUEST,
            0,
            (reused_graph.edges("p0")[0], reused_graph.edges("gap")[0]),
            (reused_graph.edges("p0_again")[0],),
            reused_graph.fairness,
            (
                frozenset(reused_graph.enabled_actions("p0")),
                frozenset(reused_graph.enabled_actions("gap")),
                frozenset(reused_graph.enabled_actions("p0_again")),
            ),
        )
        self.assertFalse(verify_counterexample(reused_graph, forged_reuse))
        with self.assertRaises(ValueError):
            search(seq_graph, ("only_one_element",))

    def test_parallel_edges_finite_failures_and_hard_oracle_bounds(self):
        # Parallel edges between A and B preserve distinct edge_id values.
        parallel = Graph([("A", "p", "B"), ("A", "p", "B"), ("B", "q", "A")], strong=("p", "q"))
        trace = self.compare(parallel)
        forged_edge = Edge(999, trace.cycle[0].action, trace.cycle[0].target)
        forged_trace = replace(trace, cycle=(forged_edge,) + trace.cycle[1:])
        self.assertFalse(verify_counterexample(parallel, forged_trace))

        # Safety invariant failure and deadlock produce FiniteFailureTrace verified independently.
        unsafe_graph = Graph([("A", "boom", "bad")], safe_fn=lambda s: s != "bad")
        inv_trace = search(unsafe_graph, REQUEST)
        self.assertIsInstance(inv_trace, FiniteFailureTrace)
        self.assertEqual(inv_trace.reason, "invariant")
        self.assertTrue(verify_counterexample(unsafe_graph, inv_trace))
        self.assertFalse(verify_counterexample(unsafe_graph, replace(inv_trace, reason="deadlock")))

        deadlock_graph = Graph([("A", "stall", "stuck")], terminal_fn=lambda s: s == "done")
        dl_trace = search(deadlock_graph, REQUEST)
        self.assertIsInstance(dl_trace, FiniteFailureTrace)
        self.assertEqual(dl_trace.reason, "deadlock")
        self.assertTrue(verify_counterexample(deadlock_graph, dl_trace))
        self.assertFalse(verify_counterexample(deadlock_graph, replace(dl_trace, reason="invariant")))

        # Hard bounds: |V| > 6 or |E| > 12 (including parallel edges) must raise ValueError.
        self.compare(Graph([(0, 0, 0)] * 12))
        with self.assertRaises(ValueError):
            oracle(Graph([(0, 0, 0)] * 13))
        with self.assertRaises(ValueError):
            oracle(Graph([(i, 0, (i + 1) % 7) for i in range(7)]))

    def test_seeded_multigraphs(self):
        rng = Random(811)
        for _ in range(150):
            n = rng.randrange(1, 6)
            rows = [(i, rng.randrange(4), rng.randrange(n)) for i in range(n)]
            extra = rng.randrange(0, 13 - n)
            rows.extend((rng.randrange(n), rng.randrange(4), rng.choice([rng.randrange(n), "done"])) for _ in range(extra))
            self.compare(Graph(rows, (0, 1), (2, 3)))


# --- Suite section: test_http_read_contracts ---
"""Cross-check HTTP success and pagination examples against their published bindings."""

import re
import unittest
from pathlib import Path

from tools.artifact_lint import core
from tools.artifact_lint.bindings import infer_openapi_success_shape


V1 = Path(__file__).resolve().parents[3] / "spec" / "v1"
TEST_HTTP_READ_CONTRACTS_ARTIFACTS = V1 / "artifacts"


class HttpReadContractsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conventions = (V1 / "zh/sync/api-conventions.md").read_text(encoding="utf-8")
        cls.paths = core.parse_yaml_file(TEST_HTTP_READ_CONTRACTS_ARTIFACTS / "openapi/arkret-service-api.openapi.yaml")["paths"]
        cls.registry = core.parse_json_file(TEST_HTTP_READ_CONTRACTS_ARTIFACTS / "registry/contract-registry.json")["operation_registry"]
        cls.operations = {row["operation"]: row for row in cls.registry["operations"]}

    def test_success_shapes_use_the_catalog_and_selected_http_response(self):
        self.assertIn("operation_registry.success_shape_kind_definitions", self.conventions)
        for operation_id, expected_kind in (
            ("ak.self.blob.resource.get.v1", "binary_stream"),
            ("ak.self.blob.resource.head.v1", "metadata_headers"),
            ("ak.server.read.describe.v1", "service_describe"),
            ("ak.edge.push.device_registration.command.unregister.v1", "empty_response"),
        ):
            with self.subTest(operation_id=operation_id):
                row = self.operations[operation_id]
                method, path = row["http"].split()
                responses = self.paths[path][method.lower()]["responses"]
                success = next(body for status, body in responses.items() if str(status).startswith("2"))
                self.assertIn(expected_kind, self.registry["success_shape_kind_definitions"])
                self.assertEqual(row["success_shape_kind"], expected_kind)
                self.assertEqual(infer_openapi_success_shape(method.lower(), success.get("content")), expected_kind)

    def test_documented_next_cursor_is_sent_to_the_registered_query_parameter(self):
        examples = dict(re.findall(r"`(ak\.[\w.]+\.v1)`[^`\n]*`(\w+)=<next_cursor>`", self.conventions))
        for operation_id, parameter in (
            ("ak.self.space.read.list.v1", "cursor"),
            ("ak.self.device_messages.read.list.v1", "cursor"),
        ):
            with self.subTest(operation_id=operation_id):
                self.assertEqual(examples[operation_id], parameter)
                row = self.operations[operation_id]
                method, path = row["http"].split()
                parameters = self.paths[path][method.lower()]["parameters"]
                query = {p["name"] for p in parameters if p.get("in") == "query"}
                self.assertEqual(query & {"before", "after", "cursor"}, {parameter})
                filename, pointer = row["response_schema_ref"].split("#")
                page = core.resolve_json_pointer(core.parse_json_file(TEST_HTTP_READ_CONTRACTS_ARTIFACTS / filename), "#" + pointer)
                self.assertIn("next_cursor", page["properties"])
                self.assertIn("has_more", page["required"])


# --- Suite section: test_http_signature_contract_closure ---
"""Tests for the HTTP Message Signature contract closure gate.

Each mutation checks a projection of the registered HTTP signature scenarios.
"""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT))

from tools.artifact_lint import bindings as _http_sig_gate
from tools.artifact_lint.core import Lint

SCENARIO = "ak.probe.scenario.v1"
PROFILE = "ak.probe.freshness.v1"
BINDING = "zh/sync/service-http-binding.md"

PROSE = """# probe

<!-- BEGIN ak-http-signature-covered-set ak.probe.scenario.v1 -->
- `@method`、`@target-uri`、`@authority`
- `arkret-operation`
- `content-digest`（条件项：带 body 时必需）
- `idempotency-key`（条件项：参与幂等时必需）
<!-- END ak-http-signature-covered-set -->

<!-- BEGIN ak-http-signature-freshness ak.probe.freshness.v1 -->
- 签名寿命上限 300 秒。
- `created` 偏差上限 30 秒。
<!-- END ak-http-signature-freshness -->
"""


def catalog() -> dict:
    return {
        "http_signature_contract_registry": {
            "registry_rules": ["one scenario per signed request"],
            "component_vocabulary": [
                {"component": component}
                for component in (
                    "@method",
                    "@target-uri",
                    "@authority",
                    "arkret-operation",
                    "content-digest",
                    "idempotency-key",
                    "source-service-id",
                )
            ],
            "common_contract": {
                "covered_components": [
                    "@method",
                    "@target-uri",
                    "@authority",
                    "arkret-operation",
                ]
            },
            "freshness_profiles": [
                {
                    "freshness_profile": PROFILE,
                    "max_signature_lifetime_seconds": 300,
                    "created_skew_seconds": 30,
                }
            ],
            "scenarios": [
                {
                    "scenario_id": SCENARIO,
                    "applies_to": "the probe surface",
                    "additional_covered_components": ["content-digest"],
                    "conditional_covered_components": [
                        {
                            "component": "idempotency-key",
                            "condition": "the request is idempotency-keyed",
                        }
                    ],
                    "freshness_profile": PROFILE,
                    "prose_bindings": [BINDING],
                    "machine_projections": [],
                    "operations": ["ak.probe.command.v1"],
                    "vectors": [],
                }
            ],
        },
        "operation_registry": {
            "operations": [
                {
                    "operation": "ak.probe.command.v1",
                    "auth_requirements": {
                        "service_signature": {
                            "signature_scenario_id": SCENARIO,
                            "standard": "RFC 9421 HTTP Message Signature",
                        }
                    },
                }
            ]
        },
    }


class HttpSignatureContractClosureTest(unittest.TestCase):
    def run_gate(
        self,
        *,
        data: dict | None = None,
        prose: str | None = None,
        extra_pages: dict[str, str] | None = None,
        projections: dict[str, object] | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            spec_root = Path(directory) / "spec" / "v1"
            artifacts = spec_root / "artifacts"
            (spec_root / "zh" / "sync").mkdir(parents=True)
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "fixtures").mkdir(parents=True)
            (spec_root / BINDING).write_text(
                PROSE if prose is None else prose, encoding="utf-8", newline="\n"
            )
            for rel, body in (extra_pages or {}).items():
                target = spec_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(body, encoding="utf-8", newline="\n")
            for rel, body in (projections or {}).items():
                target = artifacts / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    json.dumps(body, ensure_ascii=False), encoding="utf-8", newline="\n"
                )
            registry_path = artifacts / "registry" / "contract-registry.json"
            registry_path.write_text(
                json.dumps(catalog() if data is None else data, ensure_ascii=False),
                encoding="utf-8",
                newline="\n",
            )
            lint = Lint()
            with (
                mock.patch.object(_http_sig_gate, "SPEC_ROOT", spec_root),
                mock.patch.object(_http_sig_gate, "ARTIFACTS", artifacts),
                mock.patch.object(_http_sig_gate, "HTTP_SIGNATURE_CONTRACT_REGISTRY", registry_path),
            ):
                _http_sig_gate.check_http_signature_contract_closure(lint)
            return lint.errors

    def test_selector_and_scenario_drift(self):
        for suffix in ("九个签名场景", "五个场景", "5 个规范机器签名场景"):
            self.assertRedWith(self.run_gate(prose=PROSE + suffix), "scenario count disagrees")
        for header in ("Arkret-Realm-Actor-Control", "arkret-realm-actor-control"):
            self.assertRedWith(self.run_gate(extra_pages={"zh/sync/other.md": header}), "unregistered Realm control")

    def assertRedWith(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in error for error in errors), errors)

    # ---------------------------------------------------------------- baseline

    def test_a_consistent_contract_and_prose_pass(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_the_committed_spec_passes(self) -> None:
        lint = Lint()
        _http_sig_gate.check_http_signature_contract_closure(lint)
        self.assertEqual(lint.errors, [])

    def test_digest_follows_each_http_request_signature_branch(self) -> None:
        registry = json.loads(_http_sig_gate.HTTP_SIGNATURE_CONTRACT_REGISTRY.read_text(encoding="utf-8"))
        contracts = registry["http_signature_contract_registry"]["scenarios"]
        scenarios = {row["scenario_id"]: row for row in contracts}
        operations = {row["operation"]: row for row in registry["operation_registry"]["operations"]}

        def errors():
            lint = Lint()
            _http_sig_gate._check_operations(lint, registry, scenarios)
            return lint.errors

        self.assertEqual(errors(), [])
        for name, selector, required in (
            ("ak.root.identity.service_registration.read.resolve.v1", "SourceServiceId", True),
            ("ak.peer.current_state.read.exact.v1", "SourceServiceId", True),
            ("ak.self.current_state.read.exact.v1", "SourceServiceId", True),
            ("ak.self.current_state.read.exact.v1", "ManagedDeviceMetadata", True),
            ("ak.self.current_state.read.exact.v1", "SessionGrantAuth", False),
            ("ak.self.blob.command.upload.v1", "ManagedDeviceMetadata", True),
            ("ak.edge.capture_blob.command.upload.v1", "SourceServiceId", True),
            ("ak.self.committed_event.stream.subscribe.v1", "ManagedDeviceMetadata", True),
            ("ak.self.blob.resource.get.v1", "SourceServiceId", False),
            ("ak.self.blob.resource.head.v1", "ManagedDeviceMetadata", False),
        ):
            with self.subTest(operation=name, selector=selector):
                security = operations[name]["http_binding"]["security"]
                index = next(i for i, branch in enumerate(security) if selector in branch)
                branch = security[index]
                self.assertEqual("ContentDigest" in branch, required)
                with mock.patch.dict(branch):
                    if required:
                        del branch["ContentDigest"]
                    else:
                        branch["ContentDigest"] = []
                    verb = "require" if required else "omit"
                    self.assertRedWith(errors(), f"{name}: security[{index}] must {verb} ContentDigest")

    # ---------------------------------------------------------------- prose blocks

    def test_a_block_that_drops_a_component_turns_the_gate_red(self) -> None:
        prose = PROSE.replace("- `arkret-operation`\n", "")
        self.assertRedWith(self.run_gate(prose=prose), "omits arkret-operation")

    def test_a_block_that_drops_a_conditional_component_turns_the_gate_red(self) -> None:
        prose = PROSE.replace("- `idempotency-key`（条件项：参与幂等时必需）\n", "")
        self.assertRedWith(self.run_gate(prose=prose), "omits idempotency-key")

    def test_a_block_that_adds_a_component_turns_the_gate_red(self) -> None:
        prose = PROSE.replace(
            "- `arkret-operation`\n", "- `arkret-operation`\n- `source-service-id`\n"
        )
        self.assertRedWith(self.run_gate(prose=prose), "adds source-service-id")

    def test_an_unterminated_block_turns_the_gate_red(self) -> None:
        prose = PROSE.replace("<!-- END ak-http-signature-covered-set -->\n", "")
        self.assertRedWith(self.run_gate(prose=prose), "is never closed")

    def test_a_block_naming_an_unregistered_scenario_turns_the_gate_red(self) -> None:
        prose = PROSE.replace(SCENARIO, "ak.probe.scenario.nope.v1", 1)
        self.assertRedWith(self.run_gate(prose=prose), "unregistered scenario")

    def test_an_enumeration_outside_a_block_turns_the_gate_red(self) -> None:
        """The failure the gate exists for: a second, drift-free-by-luck copy."""
        prose = PROSE + "\n覆盖 `@method`、`@target-uri`、`@authority` 与 `content-digest`。\n"
        self.assertRedWith(self.run_gate(prose=prose), "outside a declared covered-set block")

    def test_a_block_on_a_page_that_is_not_a_binding_turns_the_gate_red(self) -> None:
        self.assertRedWith(
            self.run_gate(extra_pages={"zh/sync/other.md": PROSE}),
            "is not a declared prose binding",
        )

    def test_a_binding_page_without_a_block_turns_the_gate_red(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0]["prose_bindings"] = [
            BINDING,
            "zh/sync/other.md",
        ]
        self.assertRedWith(
            self.run_gate(data=data, extra_pages={"zh/sync/other.md": "no block here\n"}),
            "carries no covered-set block",
        )

    def test_a_binding_that_does_not_exist_turns_the_gate_red(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0]["prose_bindings"] = [
            "zh/sync/missing.md"
        ]
        self.assertRedWith(self.run_gate(data=data), "prose binding does not exist")

    # ---------------------------------------------------------------- freshness

    def test_a_freshness_block_missing_a_numeral_turns_the_gate_red(self) -> None:
        prose = PROSE.replace("- `created` 偏差上限 30 秒。\n", "")
        self.assertRedWith(self.run_gate(prose=prose), "does not state created_skew_seconds=30")

    def test_a_registered_profile_with_no_block_turns_the_gate_red(self) -> None:
        prose = PROSE.split("<!-- BEGIN ak-http-signature-freshness")[0]
        self.assertRedWith(self.run_gate(prose=prose), "has no block in the prose")

    def test_a_freshness_block_on_another_page_turns_the_gate_red(self) -> None:
        block = "<!-- BEGIN ak-http-signature-freshness ak.probe.freshness.v1 -->\n300 30\n<!-- END ak-http-signature-freshness -->\n"
        self.assertRedWith(
            self.run_gate(extra_pages={"zh/sync/other.md": block}),
            "the freshness window is stated only in",
        )

    def test_the_window_phrase_outside_the_block_turns_the_gate_red(self) -> None:
        prose = PROSE + "\n窗口是 `expires - created ≤ 300` 秒。\n"
        self.assertRedWith(self.run_gate(prose=prose), "states the signature window outside")

    # ------------------------------------------------- no per-operation deviation

    def test_an_unregistered_scenario_key_turns_the_gate_red(self) -> None:
        """The successor to per-operation deviations.

        `operation_freshness_overrides` used to be a registered scenario key. It was
        removed with the two five-second ceilings it existed to carry. A key nobody
        reads is how a second window contract grows back, so the scenario key set is
        closed and anything outside it is a protocol change, not a comment.
        """
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0][
            "operation_freshness_overrides"
        ] = [{"operation": "ak.probe.command.v1", "freshness_profile": PROFILE}]
        self.assertRedWith(self.run_gate(data=data), "unregistered key")

    def test_a_profile_no_scenario_resolves_turns_the_gate_red(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["freshness_profiles"].append(
            {
                "freshness_profile": "ak.probe.freshness.tight.v1",
                "max_signature_lifetime_seconds": 5,
                "created_skew_seconds": 30,
            }
        )
        self.assertRedWith(self.run_gate(data=data), "named by no scenario")

    # ---------------------------------------------------------------- boundary vector

    def boundary_catalog(self, **overrides) -> dict:
        data = catalog()
        registry = data["http_signature_contract_registry"]
        binding = {
            "vector": "ak.probe.vector.v1",
            "fixture_pointer": "fixtures/probe-fixture.json#/cases/0",
            "resolved_by_operations": ["ak.probe.command.v1"],
        }
        binding.update(overrides)
        registry["freshness_profiles"][0]["boundary_vector"] = binding
        return data

    BOUNDARY_FIXTURE = {
        "cases": [
            {
                "vector": "ak.probe.vector.v1",
                "freshness_profile": PROFILE,
            }
        ]
    }

    def run_boundary_gate(self, data: dict, fixture: dict | None = None) -> list[str]:
        return self.run_gate(
            data=data,
            projections={
                "fixtures/probe-fixture.json": self.BOUNDARY_FIXTURE
                if fixture is None
                else fixture
            },
        )

    def test_a_boundary_vector_bound_to_its_operations_passes(self) -> None:
        self.assertEqual(self.run_boundary_gate(self.boundary_catalog()), [])

    def test_an_operation_that_resolves_another_profile_turns_the_gate_red(self) -> None:
        """Restoring a per-operation ceiling has to break the evidence that denies it."""
        data = self.boundary_catalog()
        registry = data["http_signature_contract_registry"]
        registry["freshness_profiles"].append(
            {
                "freshness_profile": "ak.probe.freshness.tight.v1",
                "max_signature_lifetime_seconds": 5,
                "created_skew_seconds": 30,
            }
        )
        registry["scenarios"][0]["freshness_profile"] = "ak.probe.freshness.tight.v1"
        self.assertRedWith(self.run_boundary_gate(data), "resolves ak.probe.freshness.tight.v1")

    def test_an_operation_with_no_scenario_binding_turns_the_gate_red(self) -> None:
        data = self.boundary_catalog(resolved_by_operations=["ak.probe.command.other.v1"])
        data["operation_registry"]["operations"].append(
            {"operation": "ak.probe.command.other.v1", "auth_requirements": {}}
        )
        self.assertRedWith(self.run_boundary_gate(data), "resolves no window at all")

    def test_a_boundary_vector_naming_no_operation_turns_the_gate_red(self) -> None:
        data = self.boundary_catalog(resolved_by_operations=[])
        self.assertRedWith(self.run_boundary_gate(data), "must name the operations it decides")

    def test_a_boundary_pointer_that_does_not_resolve_turns_the_gate_red(self) -> None:
        data = self.boundary_catalog(fixture_pointer="fixtures/probe-fixture.json#/cases/7")
        self.assertRedWith(self.run_boundary_gate(data), "does not resolve")

    def test_a_case_carrying_another_vector_turns_the_gate_red(self) -> None:
        fixture = {"cases": [{"vector": "ak.probe.vector.other.v1", "freshness_profile": PROFILE}]}
        self.assertRedWith(
            self.run_boundary_gate(self.boundary_catalog(), fixture=fixture),
            "but the profile claims",
        )

    def test_a_case_stating_another_profile_turns_the_gate_red(self) -> None:
        fixture = {
            "cases": [
                {"vector": "ak.probe.vector.v1", "freshness_profile": "ak.probe.freshness.other.v1"}
            ]
        }
        self.assertRedWith(
            self.run_boundary_gate(self.boundary_catalog(), fixture=fixture),
            "states profile 'ak.probe.freshness.other.v1'",
        )

    # ---------------------------------------------------------------- machine projections

    def test_a_drifted_machine_projection_turns_the_gate_red(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0]["machine_projections"] = [
            "fixtures/probe.json#/cases/0/required_components"
        ]
        projections = {
            "fixtures/probe.json": {
                "cases": [
                    {
                        "required_components": [
                            "@method",
                            "@target-uri",
                            "@authority",
                            "content-digest",
                            "idempotency-key",
                        ]
                    }
                ]
            }
        }
        self.assertRedWith(
            self.run_gate(data=data, projections=projections),
            "missing arkret-operation",
        )

    def test_a_matching_machine_projection_passes(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0]["machine_projections"] = [
            "fixtures/probe.json#/cases/0/required_components"
        ]
        projections = {
            "fixtures/probe.json": {
                "cases": [
                    {
                        "required_components": [
                            "@authority",
                            "@method",
                            "@target-uri",
                            "arkret-operation",
                            "content-digest",
                            "idempotency-key",
                        ]
                    }
                ]
            }
        }
        self.assertEqual(self.run_gate(data=data, projections=projections), [])

    def test_a_drifted_freshness_projection_turns_the_gate_red(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0]["freshness_projections"] = [
            {
                "pointer": "fixtures/probe.json#/cases/0/max_window_seconds",
                "profile_key": "max_signature_lifetime_seconds",
            }
        ]
        projections = {"fixtures/probe.json": {"cases": [{"max_window_seconds": 120}]}}
        self.assertRedWith(
            self.run_gate(data=data, projections=projections),
            "max_signature_lifetime_seconds",
        )

    # ---------------------------------------------------------------- operations

    def test_an_operation_restating_the_covered_set_turns_the_gate_red(self) -> None:
        data = catalog()
        signature = data["operation_registry"]["operations"][0]["auth_requirements"][
            "service_signature"
        ]
        signature["covered_components"] = ["@method"]
        self.assertRedWith(self.run_gate(data=data), "restates covered_components")

    def test_an_operation_restating_the_window_turns_the_gate_red(self) -> None:
        data = catalog()
        signature = data["operation_registry"]["operations"][0]["auth_requirements"][
            "service_signature"
        ]
        signature["freshness"] = {"max_signature_lifetime_seconds": 300}
        self.assertRedWith(self.run_gate(data=data), "restates freshness")

    def test_an_operation_naming_an_unregistered_scenario_turns_the_gate_red(self) -> None:
        data = catalog()
        data["operation_registry"]["operations"][0]["auth_requirements"]["service_signature"][
            "signature_scenario_id"
        ] = "ak.probe.scenario.absent.v1"
        self.assertRedWith(self.run_gate(data=data), "unregistered scenario")

    def test_a_scenario_listing_an_unbound_operation_turns_the_gate_red(self) -> None:
        data = catalog()
        data["operation_registry"]["operations"][0]["auth_requirements"] = {}
        self.assertRedWith(self.run_gate(data=data), "does not bind the scenario")

    def test_a_scenario_listing_an_unknown_operation_turns_the_gate_red(self) -> None:
        data = catalog()
        data["http_signature_contract_registry"]["scenarios"][0]["operations"] = [
            "ak.probe.command.absent.v1"
        ]
        self.assertRedWith(self.run_gate(data=data), "names unknown operation")

    def test_a_missing_registry_turns_the_gate_red(self) -> None:
        data = copy.deepcopy(catalog())
        del data["http_signature_contract_registry"]
        self.assertRedWith(self.run_gate(data=data), "is missing")

    def test_managed_transport_nonce_is_only_a_signature_parameter(self) -> None:
        artifacts = TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "spec/v1/artifacts"
        registry = json.loads((artifacts / "registry/contract-registry.json").read_bytes())
        parameters = registry["http_signature_contract_registry"]["common_contract"]["signature_parameters"]
        self.assertEqual(parameters.count("nonce"), 1)
        schemas = artifacts / "schemas"
        device = json.loads((schemas / "applet-device-authentication.schema.json").read_bytes())
        actor = json.loads((schemas / "realm-actor.schema.json").read_bytes())
        for metadata, fields in (
            (device, {"actor_id", "device_id", "authorization_event_id", "applet_id", "effective_scope"}),
        ):
            with self.subTest(fields=fields):
                self.assertEqual(set(metadata["required"]), fields)
                self.assertEqual(set(metadata["properties"]), fields)
                self.assertIs(metadata["additionalProperties"], False)

    def test_every_registered_signature_branch_is_checked(self) -> None:
        data = json.loads((TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "spec/v1/artifacts/registry/contract-registry.json").read_text(
            encoding="utf-8"
        ))
        operation = next(
            row for row in data["operation_registry"]["operations"]
            if "managed_device_signature" in row.get("auth_requirements", {})
            and "service_signature" in row["auth_requirements"]
        )
        for key in ("service_signature", "managed_device_signature"):
            with self.subTest(key=key):
                signature = operation["auth_requirements"].pop(key)
                try:
                    self.assertRedWith(self.run_gate(data=data), f"{key} security branch mismatch")
                finally:
                    operation["auth_requirements"][key] = signature

    # ---------------------------------------------------------------- wiring

    def test_the_runner_calls_this_gate(self) -> None:
        """An imported gate that no phase calls is indistinguishable from no gate."""
        source = (TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("check_http_signature_contract_closure(lint)", source)


class FreshnessWindowBoundaryVectorTest(unittest.TestCase):
    """The boundary vector, checked against the algorithm.

    A table of hand-written accept/reject expectations is worth exactly as much
    as the reader who last checked it. These tests recompute every row from the
    registered profile, so a row that disagrees with the rules it claims to pin
    is a test failure rather than a plausible-looking line.
    """

    VECTOR = "ak.vector.service.http_signature_freshness_window_boundaries.v1"

    @classmethod
    def setUpClass(cls) -> None:
        registry = json.loads(
            (TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "spec/v1/artifacts/registry/contract-registry.json").read_text(
                encoding="utf-8"
            )
        )["http_signature_contract_registry"]
        cls.profiles = {
            row["freshness_profile"]: row for row in registry["freshness_profiles"]
        }
        fixture = json.loads(
            (TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "spec/v1/artifacts/fixtures/auth-session-proof-fixture.json").read_text(
                encoding="utf-8"
            )
        )
        cls.case = next(
            case for case in fixture["cases"] if case.get("vector") == cls.VECTOR
        )

    def test_every_rfc9421_row_follows_from_the_registered_profile(self) -> None:
        profile = self.profiles[self.case["freshness_profile"]]
        ceiling = profile["max_signature_lifetime_seconds"]
        skew = profile["created_skew_seconds"]
        now = self.case["now"]
        for row in self.case["boundaries"]:
            created, expires = row["created"], row["expires"]
            accepted = (
                0 < expires - created <= ceiling
                and abs(created - now) <= skew
                and now < expires
            )
            self.assertEqual(
                "accepted" if accepted else "rejected", row["expected"], row["name"]
            )

    def test_every_dpop_row_follows_from_the_separate_profile(self) -> None:
        dpop = self.case["dpop"]
        profile = self.profiles[dpop["freshness_profile"]]
        now = dpop["now"]
        for row in dpop["boundaries"]:
            delta = now - row["iat"]
            accepted = -profile["iat_future_seconds"] <= delta <= profile["iat_past_seconds"]
            self.assertEqual(
                "accepted" if accepted else "rejected", row["expected"], row["name"]
            )

    def test_the_dpop_row_the_rfc9421_ceiling_would_have_accepted_is_rejected(self) -> None:
        """The substitution the old prose invited: 300 seconds read as a DPoP window."""
        dpop = self.case["dpop"]
        row = next(
            item for item in dpop["boundaries"] if item["name"] == "rfc9421_ceiling_not_inherited"
        )
        rfc9421 = self.profiles["ak.http_signature.freshness.v1"]
        self.assertLessEqual(
            dpop["now"] - row["iat"], rfc9421["max_signature_lifetime_seconds"]
        )
        self.assertEqual("rejected", row["expected"])

    def test_jti_retention_outlives_the_acceptance_window(self) -> None:
        dpop = self.case["dpop"]
        profile = self.profiles[dpop["freshness_profile"]]
        self.assertGreaterEqual(
            profile["jti_retention_seconds"],
            profile["iat_past_seconds"] + profile["iat_future_seconds"],
        )

    def test_vector_covers_every_signature_freshness_boundary(self) -> None:
        names = {row["name"] for row in self.case["boundaries"]}
        self.assertLessEqual(
            {
                "lifetime_at_ceiling",
                "lifetime_over_ceiling",
                "lifetime_zero",
                "lifetime_negative",
                "created_past_boundary",
                "created_past_outside",
                "created_future_boundary",
                "created_future_outside",
                "expires_reached",
                "replay_after_cache_eviction",
            },
            names,
        )
        malformed = {row["name"] for row in self.case["malformed_parameters"]}
        self.assertLessEqual({"created_absent", "expires_absent", "created_not_integer"}, malformed)

    def test_every_shared_window_row_follows_from_the_profile(self) -> None:
        """The rows added when the two five-second ceilings were removed.

        Each row carries its own ``now`` because the point of the group is the
        relationship between the receiver clock and a declared lifetime, which a
        single case-level ``now`` cannot express.
        """
        profile = self.profiles[self.case["freshness_profile"]]
        ceiling = profile["max_signature_lifetime_seconds"]
        skew = profile["created_skew_seconds"]
        for row in self.case["removed_tightening_boundaries"]:
            created, expires, now = row["created"], row["expires"], row["now"]
            accepted = (
                0 < expires - created <= ceiling
                and abs(created - now) <= skew
                and now < expires
            )
            self.assertEqual(
                "accepted" if accepted else "rejected", row["expected"], row["name"]
            )

    def test_the_rows_prove_the_old_ceiling_no_longer_decides(self) -> None:
        """At least one accepted row must be one the removed ceiling would have rejected."""
        old_ceiling = 5
        witnesses = [
            row
            for row in self.case["removed_tightening_boundaries"]
            if row["expected"] == "accepted" and row["now"] - row["created"] > old_ceiling
        ]
        self.assertTrue(witnesses, "the group proves nothing about the removal")

    def test_a_short_declared_lifetime_still_expires(self) -> None:
        """Removing the ceiling did not turn every signature into a 300-second one."""
        rows = {row["name"]: row for row in self.case["removed_tightening_boundaries"]}
        self.assertEqual("rejected", rows["short_declared_lifetime_at_expires"]["expected"])
        self.assertEqual("rejected", rows["short_declared_lifetime_past_expires"]["expected"])
        self.assertEqual("accepted", rows["short_declared_lifetime_receiver_behind"]["expected"])

    def test_v1_registers_exactly_one_rfc9421_window(self) -> None:
        rfc9421 = {
            profile_id
            for profile_id, row in self.profiles.items()
            if "max_signature_lifetime_seconds" in row
        }
        self.assertEqual({"ak.http_signature.freshness.v1"}, rfc9421)

    def test_the_two_operations_that_carried_a_ceiling_resolve_the_shared_window(self) -> None:
        registry = json.loads(
            (TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "spec/v1/artifacts/registry/contract-registry.json").read_text(
                encoding="utf-8"
            )
        )
        scenarios = {
            row["scenario_id"]: row
            for row in registry["http_signature_contract_registry"]["scenarios"]
        }
        operations = {
            row["operation"]: row
            for row in registry["operation_registry"]["operations"]
        }
        for operation_id in (
            "ak.peer.signal.command.relay.v1",
            "ak.peer.keys.read.lookup.v1",
        ):
            signature = operations[operation_id]["auth_requirements"]["service_signature"]
            scenario = scenarios[signature["signature_scenario_id"]]
            self.assertEqual(
                "ak.http_signature.freshness.v1",
                scenario["freshness_profile"],
                operation_id,
            )
            self.assertIn(operation_id, self.case["resolved_by_operations"])

    def test_the_vector_is_registered_and_carried_by_the_fixture(self) -> None:
        registry = json.loads(
            (TEST_HTTP_SIGNATURE_CONTRACT_CLOSURE_ROOT / "spec/v1/artifacts/registry/vector-registry.json").read_text(
                encoding="utf-8"
            )
        )
        row = next(
            item for item in registry["vectors"] if item["vector"] == self.VECTOR
        )
        self.assertEqual("active", row["status"])
        self.assertEqual(["auth-session-proof-fixture.json"], row["applies_to_fixtures"])


# --- Suite section: test_openapi_policy_projection ---
#!/usr/bin/env python3

import unittest
import copy

import yaml

from tools import artifact_pipeline
from tools.pipeline.openapi_projection import project


class OpenApiPolicyProjectionTests(unittest.TestCase):
    def test_body_schema_tracks_the_operation_source_and_rejects_parallel_http_catalog(self):
        catalog = {
            'operation_registry': {
                'high_security_session_authentication_policy': {
                    'applies_to_operation_id_prefix': 'ak.self.', 'protected_operation_default': 'required'},
                'operations': [{
                    'operation': 'ak.self.example.command.submit.v1', 'http': 'POST /example',
                    'request_schema_ref': 'schemas/example.schema.json#/$defs/first',
                    'http_binding': {'requestBody': {'content': {
                        'application/json': {'operation_schema': 'request'}}}, 'responses': {'204': {'description': 'Done'}}},
                }],
            },
            'http_openapi': {'document': {'info': {}}, 'path_items': {}},
        }
        def request_ref(source):
            operation = yaml.safe_load(project(source, '1.0.0-candidate'))['paths']['/example']['post']
            return operation['requestBody']['content']['application/json']['schema']['$ref']
        self.assertEqual(request_ref(catalog), '../schemas/example.schema.json#/$defs/first')
        catalog['operation_registry']['operations'][0]['request_schema_ref'] = 'schemas/example.schema.json#/$defs/second'
        self.assertEqual(request_ref(catalog), '../schemas/example.schema.json#/$defs/second')
        stale = copy.deepcopy(catalog)
        stale['http_openapi']['operations'] = {}
        with self.assertRaisesRegex(ValueError, 'canonical operation rows'):
            project(stale, '1.0.0-candidate')

        for duplicate_path in ('/example/{item_id}', '/example/{other_id}'):
            with self.subTest(duplicate_path=duplicate_path):
                ambiguous = copy.deepcopy(catalog)
                operations = ambiguous['operation_registry']['operations']
                operations[0]['http'] = 'POST /example/{item_id}'
                operations.append({
                    **operations[0],
                    'operation': 'ak.self.example.command.replace.v1',
                    'http': 'POST ' + duplicate_path,
                })
                with self.assertRaisesRegex(ValueError, 'ambiguous HTTP binding'):
                    project(ambiguous, '1.0.0-candidate')

    def test_projection_uses_canonical_binding_and_policy(self) -> None:
        catalog = {
            "operation_registry": {
                "high_security_session_authentication_policy": {
                    "applies_to_operation_id_prefix": "ak.self.",
                    "protected_operation_default": "rfc9421_session_public_key_required",
                },
                "operations": [
                    {"operation": "ak.self.example.read.list.v1", "http": "GET /_arkret/self/examples", "body_class": "non_streaming_json", "body_class": "non_streaming_json",
                     "http_binding": {
                         "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                         "responses": {"200": {"openapi_reference": "#/components/responses/Result"}},
                     }}
                ],
            },
            "http_openapi": {
                "document": {"openapi": "3.2.0", "info": {"title": "Arkret Service API"}},
                "path_items": {},
            },
        }
        error_mapping = {
            "error_outcomes": [],
            "http_projection": {"all_bindings": [], "issuance_operations": []},
            "operations": [{"operation": "ak.self.example.read.list.v1",
                            "operation_specific": ["not_found", "audit_reason", "service_failure"]}],
        }
        error_registry = {"reason_codes": [], "codes": [
            {"code": "query_invalid", "http_status": 400, "status": "active", "scope": "both"},
            {"code": "not_found", "http_status": 404, "status": "active", "scope": "both"},
            {"code": "service_failure", "http_status": 502, "status": "active", "scope": "service_call"},
        ]}
        for code in error_registry["codes"]:
            code["type_uri"] = "https://arkret.org/problems/" + code["code"]
            code["default_recovery_class"] = "fail_terminal_no_retry"
        with self.assertRaisesRegex(ValueError, "audit_reason"):
            project(catalog, artifact_pipeline.current_release_tag()[1:],
                    error_mapping=error_mapping, error_registry=error_registry)
        error_mapping["operations"][0]["operation_specific"].remove("audit_reason")
        result = yaml.safe_load(project(catalog, artifact_pipeline.current_release_tag()[1:],
                                        error_mapping=error_mapping, error_registry=error_registry))
        self.assertEqual(result["info"]["version"], artifact_pipeline.current_release_tag()[1:])
        self.assertEqual(result["x-arkret-high-security-session-authentication-policy"], {
            "applies_to_operation_id_prefix": "ak.self.",
            "protected_operation_default": "rfc9421_session_public_key_required",
            "new_operations_fail_closed": True,
        })
        operation = result["paths"]["/_arkret/self/examples"]["get"]
        self.assertEqual(operation["operationId"], "ak.self.example.read.list.v1")
        self.assertEqual([p["name"] for p in operation["parameters"]], ["limit"])
        self.assertEqual(operation["responses"]["200"]["$ref"], "#/components/responses/Result")
        self.assertEqual(set(operation["responses"]), {"200", "400", "404", "502"})
        self.assertIn("application/problem+json", operation["responses"]["404"]["content"])


# --- Suite section: test_openapi_property_case ---
"""Mutation checks for actual OpenAPI schema positions and exact ownership."""

import copy
import unittest
from unittest.mock import patch

from tools.artifact_lint.core import Lint
from tools.artifact_lint import naming_contracts


class OpenApiPropertyCaseTests(unittest.TestCase):
    def errors(self, document):
        lint = Lint()
        with patch.object(naming_contracts, 'load_yaml', return_value=document):
            naming_contracts.check_openapi_wire_property_name_case(lint)
        return lint.errors

    def bad(self):
        return {'type': 'object', 'properties': {'camelCase': {'type': 'string'}}}

    def media(self):
        return {'content': {'application/json': {'schema': self.bad()}}}

    def test_real_document_passes_and_schema_positions_are_unique(self):
        lint = Lint()
        naming_contracts.check_openapi_wire_property_name_case(lint)
        self.assertEqual(lint.errors, [])
        document = naming_contracts.load_yaml(lint, naming_contracts.ARTIFACTS / 'openapi/arkret-service-api.openapi.yaml')
        positions = [pointer for pointer, _ in naming_contracts.openapi_schema_positions(document)]
        self.assertTrue(positions)
        self.assertEqual(len(positions), len(set(positions)))

    def test_component_and_inline_binding_slots_are_reached(self):
        cases = [
            {'components': {'schemas': {'Payload': self.bad()}}},
            {'components': {'parameters': {'Input': {'name': 'q', 'in': 'query', 'schema': self.bad()}}}},
            {'components': {'headers': {'x-custom-header': {'schema': self.bad()}}}},
            {'components': {'requestBodies': {'Input': self.media()}}},
            {'components': {'responses': {'Output': self.media()}}},
            {'components': {'pathItems': {'StoredPath': {'post': {'requestBody': self.media()}}}}},
            {'paths': {'/one': {'parameters': [{'in': 'query', 'name': 'q', 'schema': self.bad()}]}}},
            {'paths': {'/one': {'post': {'parameters': [{'name': 'q', 'in': 'query', **self.media()}]}}}},
            {'paths': {'/one': {'post': {'requestBody': self.media()}}}},
            {'paths': {'/one': {'post': {'responses': {'200': self.media()}}}}},
            {'paths': {'/one': {'get': {'responses': {'200': {'headers': {'x-custom-header': {'schema': self.bad()}}}}}}}},
            {'webhooks': {'x-custom-hook': {'post': {'requestBody': self.media()}}}},
            {'paths': {'/one': {'additionalOperations': {'CUSTOM': {'requestBody': self.media()}}}}},
            {'components': {'callbacks': {'Callback': {'{$request.body#/url}': {'post': {'requestBody': self.media()}}}}}},
            {'paths': {'/one': {'post': {'callbacks': {'Callback': {'{$request.body#/url}': {'post': {'requestBody': self.media()}}}}}}}},
            {'components': {'requestBodies': {'Input': {'content': {'application/json': {'encoding': {'field': {'headers': {'X-Header': {'schema': self.bad()}}}}}}}}}},
            {'components': {'requestBodies': {'Input': {'content': {'application/json-seq': {'itemSchema': self.bad()}}}}}},
        ]
        for index, document in enumerate(cases):
            with self.subTest(index=index):
                errors = self.errors(document)
                self.assertEqual(len(errors), 1, errors)
                self.assertIn('camelCase', errors[0])

    def test_every_schema_combinator_and_definition_position_is_reached(self):
        containers = [{key: [self.bad()]} for key in ('allOf', 'anyOf', 'oneOf', 'prefixItems')]
        containers += [{key: self.bad()} for key in ('not', 'if', 'then', 'else', 'contains', 'items',
                       'additionalProperties', 'unevaluatedProperties', 'additionalItems', 'unevaluatedItems',
                       'propertyNames', 'contentSchema')]
        containers += [{key: {'nested': self.bad()}} for key in ('$defs', 'definitions', 'properties',
                       'dependentSchemas', 'dependencies', 'patternProperties')]
        for index, schema in enumerate(containers):
            with self.subTest(index=index):
                errors = self.errors({'components': {'schemas': {'Payload': schema}}})
                self.assertEqual(len(errors), 1, errors)

    def test_examples_vendor_extensions_and_dynamic_instance_keys_are_not_schemas(self):
        fake = {'properties': {'camelCase': {}}, '$defs': {'Fake': self.bad()}, 'schema': self.bad()}
        document = {'x-root': fake, 'components': {'examples': {'Payload': {'value': fake}},
                    'schemas': {'Actual': {'type': 'object', 'properties': {'valid_name': {}},
                    'example': fake, 'examples': [fake], 'default': fake, 'x-extension': fake}}},
                    'paths': {'x-path-extension': fake, '/one': {'get': {'x-operation-extension': fake,
                    'requestBody': {'content': {'application/json': {'schema': {'type': 'string'},
                    'example': fake, 'examples': {'sample': {'value': fake}}}}}}}}}
        self.assertEqual(self.errors(document), [])

    def test_precise_external_marker_does_not_propagate_to_nested_or_reference_nodes(self):
        marker = {'specification': 'External Example', 'anchor': 'https://example.org/spec#object',
                  'external_properties': ['camelCase']}
        external = self.bad()
        external['x-arkret-external-literal-object'] = marker
        self.assertEqual(self.errors({'components': {'schemas': {'External': external}}}), [])
        for changed_marker in ({'specification': 'External Example'}, {**marker, 'extra': True}, None):
            changed = {**external, 'x-arkret-external-literal-object': changed_marker}
            self.assertTrue(self.errors({'components': {'schemas': {'External': changed}}}))
        nested = copy.deepcopy(external)
        nested['properties']['nested'] = self.bad()
        self.assertEqual(len(self.errors({'components': {'schemas': {'External': nested}}})), 1)
        referenced = {'components': {'schemas': {'Source': external, 'Other': self.bad(),
                      'Alias': {'$ref': '#/components/schemas/Other', 'x-arkret-external-literal-object': marker}}}}
        errors = self.errors(referenced)
        self.assertTrue(any('/Other/' in error and 'camelCase' in error for error in errors), errors)
        self.assertTrue(any('/Alias/' in error and 'stale annotation' in error for error in errors), errors)

    def test_dynamic_map_key_is_not_a_property_but_its_value_schema_is(self):
        valid = {'type': 'object', 'patternProperties': {'Camel.*': {'type': 'string'}}, 'additionalProperties': True}
        self.assertEqual(self.errors({'components': {'schemas': {'Map': valid}}}), [])
        invalid = {'type': 'object', 'patternProperties': {'Camel.*': self.bad()}}
        errors = self.errors({'components': {'schemas': {'Map': invalid}}})
        self.assertEqual(len(errors), 1, errors)

    def test_reference_object_ignored_siblings_are_not_new_schema_declarations(self):
        document = {'components': {
            'parameters': {'Good': {'name': 'q', 'in': 'query', 'schema': {'type': 'string'}},
                           'Ref': {'$ref': '#/components/parameters/Good', 'schema': self.bad()}},
            'headers': {'Good': {'schema': {'type': 'string'}},
                        'Ref': {'$ref': '#/components/headers/Good', 'schema': self.bad()}},
            'requestBodies': {'Good': {'content': {}},
                             'Ref': {'$ref': '#/components/requestBodies/Good', **self.media()}},
            'responses': {'Good': {'description': 'fine'},
                          'Ref': {'$ref': '#/components/responses/Good', **self.media()}},
            'callbacks': {'Good': {}, 'Ref': {'$ref': '#/components/callbacks/Good',
                          '{$request.body#/url}': {'post': {'requestBody': self.media()}}}},
        }}
        self.assertEqual(self.errors(document), [])
        document['components']['schemas'] = {'Good': {'type': 'object'},
            'Sibling': {'$ref': '#/components/schemas/Good', **self.bad()}}
        document['components']['pathItems'] = {'Good': {},
            'Sibling': {'$ref': '#/components/pathItems/Good', 'post': {'requestBody': self.media()}}}
        self.assertEqual(len(self.errors(document)), 2)

    def test_yaml_non_string_property_keys_are_diagnostics_not_tracebacks(self):
        schema = {'properties': {42: {'type': 'string'}}}
        errors = self.errors({'components': {'schemas': {'Payload': schema}}})
        self.assertEqual(len(errors), 1)
        self.assertIn('property names must be strings', errors[0])
        schema['x-arkret-external-literal-object'] = {
            'specification': 'External Example', 'anchor': 'https://example.org/spec#object'}
        self.assertTrue(self.errors({'components': {'schemas': {'Payload': schema}}}))

    def test_recursive_local_references_activate_only_their_actual_targets(self):
        document = {'components': {'schemas': {'Root': {'$ref': '#/x-schema'}}},
                    'x-schema': {'properties': {'camelCase': {}, 'next_value': {'$ref': '#/x-schema'}}},
                    'x-unused': self.bad()}
        errors = self.errors(document)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn('/x-schema/properties/camelCase', errors[0])
        positions = [path for path, _ in naming_contracts.openapi_schema_positions(document)]
        self.assertEqual(len(positions), len(set(positions)))

    def test_missing_local_reference_is_a_diagnostic(self):
        errors = self.errors({'components': {'schemas': {'Root': {'$ref': '#/missing'}}}})
        self.assertTrue(any('does not resolve' in error for error in errors), errors)

    def test_external_anchor_urls_keep_legal_iri_and_ipv6_authorities(self):
        from tools.artifact_lint.naming import external_anchor_is_valid
        for anchor in ('https://example.org/spec#section', 'https://例子.测试/spec#部分',
                       'https://[2001:db8::1]:443/spec#section'):
            self.assertTrue(external_anchor_is_valid(anchor), anchor)
        for anchor in ('https://?q#part', 'https://example.org:/#part',
                       'https://example.org:65536/#part', 'https://example.org:bad/#part',
                       'https://example.org/\x00#part', 'https://example.org/#',
                       'https://example.org/ bad#part'):
            self.assertFalse(external_anchor_is_valid(anchor), anchor)

    def test_json_anchor_index_ignores_instance_anchors_and_nested_resources(self):
        from tools.artifact_lint.naming import enumerate_schema_properties
        document = {'$id': 'https://example.org/root', '$defs': {
            'Real': {'$anchor': 'real', 'properties': {'actual_name': {}}},
            'Other': {'$id': 'other', '$anchor': 'real', 'properties': {'other_name': {}}}},
            'allOf': [{'$ref': '#real'}],
            'examples': [{'$anchor': 'real', 'properties': {'camelCase': {}}}]}
        paths = [occurrence.pointer for occurrence in enumerate_schema_properties('one', document)]
        self.assertEqual(len(paths), 2)
        self.assertFalse(any('examples' in path for path in paths))

    def test_referenced_media_schema_registers_its_own_resource(self):
        document = {'components': {'mediaTypes': {'Payload': {'$ref': '#/x-media'}}},
            'x-media': {'schema': {'$id': 'https://example.org/payload',
                '$defs': {'Value': self.bad()}, '$ref': '#/$defs/Value'}}}
        errors = self.errors(document)
        self.assertTrue(any('/x-media/schema/$defs/Value/properties/camelCase' in error for error in errors), errors)

    def test_dynamic_reference_and_nested_resource_follow_real_targets(self):
        from tools.artifact_lint.naming import enumerate_schema_properties, naive_property_occurrences
        document = {'$id': 'https://example.org/root', '$defs': {'Nested': {
            '$id': 'nested', '$defs': {'Value': self.bad()}, '$ref': '#/$defs/Value'}},
            '$dynamicRef': '#/x-schema', 'x-schema': self.bad()}
        occurrences = list(enumerate_schema_properties('one', document))
        self.assertEqual(len(occurrences), 2)
        self.assertEqual({(value.pointer, value.name) for value in occurrences}, naive_property_occurrences(document))

    def test_malformed_pointer_and_scalar_targets_fail_closed(self):
        for document in ({'$ref': '#/x~2schema', 'x~2schema': {}}, {'$ref': '#/x-schema', 'x-schema': 'data'}):
            with self.subTest(document=document):
                errors = self.errors({'components': {'schemas': {'Root': document}}})
                self.assertTrue(errors)

    def test_json_owner_coverage_keeps_file_identity(self):
        original = naming_contracts.enumerate_property_owners
        def incomplete(file_name, document):
            return original(file_name, document) if file_name == 'one.schema.json' else iter(())
        documents = {name: {'properties': {'valid_name': {}}}
                     for name in ('one.schema.json', 'two.schema.json')}
        lint = Lint()
        with patch.object(naming_contracts, 'enumerate_property_owners', side_effect=incomplete):
            naming_contracts.check_wire_property_name_case(lint, documents)
        self.assertTrue(any('disagrees' in error and 'two.schema.json' in error for error in lint.errors), lint.errors)


# --- Suite section: test_operation_error_mapping_alias ---
"""The error mapping's HTTP aliases must follow the canonical operation registry."""


import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.artifact_lint import safety
from tools.artifact_lint.core import ARTIFACTS, Lint


class OperationErrorMappingAliasTest(unittest.TestCase):
    def run_gate(self, mutate=None) -> list[str]:
        paths = {
            (ARTIFACTS / "registry" / name).resolve(): json.loads(
                (ARTIFACTS / "registry" / name).read_text(encoding="utf-8")
            )
            for name in (
                "error-code-registry.json",
                "operations-error-mapping.json",
                "operation-registry.json",
            )
        }
        documents = copy.deepcopy(paths)
        if mutate is not None:
            mutate(documents[ARTIFACTS.joinpath("registry/operations-error-mapping.json").resolve()])
        original_load = safety.load_json

        def load_json(lint: Lint, path: Path):
            return documents.get(path.resolve()) or original_load(lint, path)

        with patch.object(safety, "load_json", side_effect=load_json):
            lint = Lint()
            safety.check_operations_error_mapping_closure(lint)
        return [str(error) for error in lint.errors]

    def test_current_aliases_match_operation_registry(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_last_http_producer_cannot_be_removed(self) -> None:
        def mutate(mapping: dict) -> None:
            for row in mapping["operations"]:
                if "track_disabled" in row["operation_specific"]:
                    row["operation_specific"].remove("track_disabled")

        self.assertTrue(any(
            "active HTTP Problem has no operation or pre-dispatch producer: 'track_disabled'" in error
            for error in self.run_gate(mutate)
        ))

    def test_account_cursor_recovery_errors_cannot_be_omitted(self) -> None:
        for code in ("cursor_expired", "cursor_integrity_invalid"):
            with self.subTest(code=code):
                def mutate(mapping: dict) -> None:
                    row = next(
                        row for row in mapping["operations"]
                        if row["operation"] == "ak.self.account.stream.subscribe.v1"
                    )
                    row["operation_specific"].remove(code)

                errors = self.run_gate(mutate)
                self.assertTrue(any("cursor recovery errors missing" in error for error in errors), errors)

    def test_explicit_non_enumerating_not_found_cannot_be_omitted(self) -> None:
        for identifier in ("ak.open.principal.resolution.resource.get.v1", "ak.peer.current_state.read.exact.v1", "ak.edge.applet.ghost.read.resolve.v1", "ak.self.realm_actor.material.read.resolve.v1"):
            with self.subTest(operation=identifier):
                def mutate(mapping: dict) -> None:
                    row = next(row for row in mapping["operations"] if row["operation"] == identifier)
                    row["operation_specific"].remove("not_found")
                self.assertTrue(any("explicit domain error mapping missing" in error for error in self.run_gate(mutate)))

    def test_explicit_revision_unavailable_cannot_be_omitted(self) -> None:
        def mutate(mapping: dict) -> None:
            row = next(row for row in mapping["operations"] if row["operation"] == "ak.peer.current_state.read.exact.v1")
            row["operation_specific"].remove("revision_unavailable")
        self.assertTrue(any("explicit domain error mapping missing: revision_unavailable" in error for error in self.run_gate(mutate)))

    def test_retired_alias_is_rejected(self) -> None:
        def mutate(mapping: dict) -> None:
            row = next(
                row for row in mapping["operations"]
                if row["operation"] == "ak.self.committed_event.resource.get.v1"
            )
            row["http_alias"] = "GET /_arkret/self/events/{event_id}"

        errors = self.run_gate(mutate)
        self.assertTrue(any("http_alias differs" in error for error in errors), errors)

    def test_consume_current_device_error_cannot_be_omitted(self) -> None:
        def mutate(mapping: dict) -> None:
            row = next(
                row for row in mapping["operations"]
                if row["operation"] == "ak.self.keys.keypackages.command.consume.v1"
            )
            row["operation_specific"].remove("device_unauthorized")

        errors = self.run_gate(mutate)
        self.assertTrue(any("consume current Device authorization error missing" in error for error in errors), errors)

    def test_consume_current_device_error_is_endpoint_specific_http_403(self) -> None:
        registry = json.loads(
            (ARTIFACTS / "registry/error-code-registry.json").read_text(encoding="utf-8")
        )
        code = next(row for row in registry["reason_codes"] if row["code"] == "device_unauthorized")
        self.assertEqual(code["problem_code"], "endpoint_revoked_or_fenced")
        self.assertEqual((code["response_status"], code["status"]), (403, "active"))
        mapping = json.loads(
            (ARTIFACTS / "registry/operations-error-mapping.json").read_text(encoding="utf-8")
        )
        row = next(
            row for row in mapping["operations"]
            if row["operation"] == "ak.self.keys.keypackages.command.consume.v1"
        )
        self.assertIn("device_unauthorized", row["operation_specific"])
        self.assertNotIn("device_unauthorized", mapping["rules"]["universal_codes"])


# --- Suite section: test_operation_reference_surface_equality ---
"""Mutations for internal operation-set membership."""


import sys
import unittest
from pathlib import Path

TEST_OPERATION_REFERENCE_SURFACE_EQUALITY_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_OPERATION_REFERENCE_SURFACE_EQUALITY_ROOT))

from tools.artifact_lint.bindings import check_internal_operation_set_subset
from tools.artifact_lint.core import Lint


OP_ONE = "ak.self.probe.command.one.v1"
OP_TWO = "ak.peer.probe.read.two.v1"
PATH = Path("probe/operation-registry.json")

class OperationReferenceSurfaceEqualityTest(unittest.TestCase):
    def test_internal_operation_set_must_be_registry_subset(self) -> None:
        lint = Lint()
        check_internal_operation_set_subset(
            lint,
            PATH,
            {OP_ONE},
            {"public_metadata_operations": {OP_ONE, OP_TWO}},
        )
        self.assertTrue(any("unregistered operation_id" in error for error in lint.errors), lint.errors)


# --- Suite section: operation_schema_and_closure_contracts ---
"""Regression checks for operation contracts and bundle membership."""


import sys
import json
import unittest
from pathlib import Path

import yaml

OPERATION_CLOSURE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(OPERATION_CLOSURE_ROOT))

from tools.artifact_lint.foundation import operation_bundle_inclusion_errors


OPERATION_CLOSURE_ARTIFACTS = OPERATION_CLOSURE_ROOT / "spec" / "v1" / "artifacts"
SPEC_ZH = OPERATION_CLOSURE_ROOT / "spec" / "v1" / "zh"


def load(relative: str) -> dict:
    return json.loads((OPERATION_CLOSURE_ARTIFACTS / relative).read_text(encoding="utf-8"))


class OperationSchemaAndClosureContractsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = load("registry/contract-registry.json")
        self.operations = {
            row["operation"]: row
            for row in self.contract["operation_registry"]["operations"]
        }

    def test_delivery_status_is_a_complete_registered_operation(self) -> None:
        operation_id = "ak.self.committed_event.delivery_status.resource.get.v1"
        row = self.operations[operation_id]
        self.assertEqual("GET /_arkret/self/committed-events/{event_id}/delivery-status", row["http"])
        self.assertIsNone(row.get("request_schema_ref"))
        events_surface = next(
            row
            for row in self.contract["operation_registry"]["surface_groups"]
            if row["surface"] == "events_sync"
        )
        self.assertIn(operation_id, events_surface["operations"])

    def test_delivery_status_is_closed_across_openapi_and_prose(self) -> None:
        operation_id = "ak.self.committed_event.delivery_status.resource.get.v1"
        openapi = yaml.safe_load(
            (OPERATION_CLOSURE_ARTIFACTS / "openapi" / "arkret-service-api.openapi.yaml").read_text(
                encoding="utf-8"
            )
        )
        endpoint = openapi["paths"]["/_arkret/self/committed-events/{event_id}/delivery-status"]["get"]
        self.assertNotIn("/_arkret/self/events/delivery-status", openapi["paths"])
        self.assertEqual(operation_id, endpoint["operationId"])
        self.assertNotIn("Arkret-Operation", [row.get("name") for row in endpoint["parameters"]])
        self.assertNotIn("requestBody", endpoint)
        path_param = next(row for row in endpoint["parameters"] if row.get("in") == "path")
        self.assertEqual("event_id", path_param["name"])
        self.assertTrue(path_param["required"])
        self.assertEqual("#/components/schemas/EventId", path_param["schema"]["$ref"])
        self.assertEqual(
            "#/components/schemas/EventDeliveryStatusResponseBody",
            endpoint["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        )

        binding = (SPEC_ZH / "sync" / "service-http-binding.md").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "| `ak.self.committed_event.delivery_status.resource.get.v1` | `GET "
            "/_arkret/self/committed-events/{event_id}/delivery-status` |",
            binding,
        )

    def test_actor_private_effects_and_operation_count_are_in_prose_indexes(self) -> None:
        spec_map = (SPEC_ZH / "spec-map.md").read_text(encoding="utf-8")
        self.assertIn("`models/actor-private-effects.md`", spec_map)
        readiness = (SPEC_ZH / "overview" / "release-readiness.md").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            f"| Service operation | {len(json.loads((OPERATION_CLOSURE_ROOT / 'spec/v1/artifacts/registry/operation-registry.json').read_text())['operations'])} | `artifacts/registry/operation-registry.json` |",
            readiness,
        )

    def test_delivery_target_key_replaces_non_typed_target_id(self) -> None:
        registry = json.loads(
            (OPERATION_CLOSURE_ROOT / "tools" / "data/naming/identifier-classification-registry.json").read_text(
                encoding="utf-8"
            )
        )
        rows = [row for row in registry["classifications"] if row["name"] == "target_id"]
        self.assertEqual([], rows)
        target = load("schemas/service-operation-dtos.schema.json")["$defs"]["EventDeliveryTargetStatus"]
        self.assertIn("delivery_target_key", target["required"])

    def test_delivery_status_response_is_closed(self) -> None:
        defs = load("schemas/service-operation-dtos.schema.json")["$defs"]
        self.assertNotIn("EventDeliveryStatusRequestBody", defs)
        outcome = defs["EventDeliveryStatusResponseBody"]
        target = defs["EventDeliveryTargetStatus"]
        self.assertEqual(["targets"], outcome["required"])
        self.assertNotIn("event_id", outcome["properties"])
        self.assertFalse(outcome["additionalProperties"])
        self.assertFalse(target["additionalProperties"])
        self.assertEqual(
            [
                "pending_route",
                "pending_delivery",
                "delivered",
                "cancelled_authority_lost",
            ],
            defs["EventDeliveryTargetState"]["enum"],
        )

    def test_delivery_fixture_uses_the_read_surface_not_a_stale_submit_field(self) -> None:
        text = (OPERATION_CLOSURE_ARTIFACTS / "fixtures" / "fanout-route-miss-fixture.json").read_text(
            encoding="utf-8"
        )
        self.assertIn("GET ak.self.committed_event.delivery_status.resource.get.v1", text)
        self.assertNotIn("pending_delivery_count", text)

    def test_single_submit_registration_closes_replay_contract(self) -> None:
        fixture = load("fixtures/pcr-genesis-fixture.json")
        mappings = load("registry/operations-error-mapping.json")
        errors = load("registry/error-code-registry.json")
        for artifact in (fixture, mappings, errors):
            self.assertNotIn("identity_creation_challenge_", json.dumps(artifact))
        saga_vector = next(row for row in load("registry/vector-registry.json")["vectors"]
                           if row["vector"] == "ak.vector.identity.registration_saga.v1")
        self.assertNotIn("challenge", saga_vector["description"].lower())
        self.assertNotIn("challenge_issuance_contract", fixture)
        cases = {row["name"]: row for row in fixture["registration_saga_cases"]}
        self.assertNotIn("challenge", json.dumps(cases))
        self.assertEqual(cases["lease_lost_before_freeze"]["expected"], {
            "http_status": 409, "code": "failed_precondition",
            "extensions": {"reason_code": "identity_creation_lease_fenced"},
            "writes": 0, "registry_requests": 0,
        })
        self.assertEqual(cases["replace_bearer_without_resigning"]["expected"],
                         "freeze_without_new_root_signature")
        self.assertEqual(cases["different_bytes_after_freeze"]["expected"],
                         {"http_status": 409, "code": "duplicate_conflict", "writes": 0})
        self.assertEqual(cases["completed_exact_replay"]["expected"], {
            "response": "original_account_register_response_body",
            "external_requests": 0, "new_grants": 0, "registration_writes": 0,
        })

    def test_abandonment_has_no_preceding_challenge_contract(self) -> None:
        forbidden = "issue_identity_abandonment_challenge"
        self.assertNotIn(forbidden, json.dumps(self.contract))
        fixture = load("fixtures/pcr-genesis-fixture.json")[
            "provisional_identity_abandonment"
        ]
        self.assertNotIn("challenge_operation", fixture)
        self.assertNotIn("challenge", fixture)
        self.assertEqual(
            [
                "record_orphan_anchor_tombstone_audit_reservation",
                "suppress_reserved_identity_creation_on_every_holder_readable_surface",
                "release_identity_creation_lease",
            ],
            fixture["atomic_writes"],
        )
        error_rows = {
            row["operation"]: row
            for row in load("registry/operations-error-mapping.json")["operations"]
        }
        abandonment = error_rows["ak.gate.account.identity_creation.command.abandon.v1"]
        self.assertNotIn("identity_creation_challenge_expired", abandonment["operation_specific"])
        self.assertNotIn(
            "identity_creation_challenge_already_consumed",
            abandonment["operation_specific"],
        )


class OperationBundleInclusionTest(unittest.TestCase):
    def bundle(self, name, operations, included=None, role="station"):
        row = {
            "operation_bundle_id": f"ak.operation_bundle.{role}.{name}.v1",
            "service_kind": role,
            "members": [{"operation": operation, "binding_kind": "http_json"} for operation in operations],
        }
        if included is not None:
            row["included_operation_bundle_ids"] = included
        return row

    def test_declared_strict_inclusion_accepts_only_shared_exact_pairs(self):
        child = self.bundle("issuer", ["issue"])
        parent = self.bundle("lifecycle", ["issue", "activate"], [child["operation_bundle_id"]])
        self.assertEqual([], operation_bundle_inclusion_errors([child, parent]))

    def test_undeclared_overlap_stays_rejected(self):
        self.assertTrue(operation_bundle_inclusion_errors([
            self.bundle("issuer", ["issue"]), self.bundle("lifecycle", ["issue", "activate"])
        ]))

    def test_missing_or_non_v1_inclusion_is_rejected(self):
        for target in ["ak.operation_bundle.station.missing.v1", "ak.operation_bundle.station.issuer.v2"]:
            with self.subTest(target=target):
                self.assertTrue(operation_bundle_inclusion_errors([self.bundle("lifecycle", ["issue", "activate"], [target])]))

    def test_cross_role_inclusion_is_rejected_without_banning_cross_role_pairs(self):
        child = self.bundle("issuer", ["issue"], role="identity_registry")
        parent = self.bundle("lifecycle", ["issue", "activate"])
        self.assertEqual([], operation_bundle_inclusion_errors([child, parent]))
        parent["included_operation_bundle_ids"] = [child["operation_bundle_id"]]
        self.assertTrue(operation_bundle_inclusion_errors([child, parent]))

    def test_empty_equal_and_partial_member_sets_are_rejected(self):
        for operations in [[], ["issue", "activate"], ["issue", "other"]]:
            with self.subTest(operations=operations):
                child = self.bundle("issuer", operations)
                parent = self.bundle("lifecycle", ["issue", "activate"], [child["operation_bundle_id"]])
                self.assertTrue(operation_bundle_inclusion_errors([child, parent]))

    def test_binding_mismatch_is_not_containment(self):
        child = self.bundle("issuer", ["issue"])
        child["members"][0]["binding_kind"] = "websocket"
        parent = self.bundle("lifecycle", ["issue", "activate"], [child["operation_bundle_id"]])
        self.assertTrue(operation_bundle_inclusion_errors([child, parent]))

    def test_cycle_and_self_inclusion_are_rejected(self):
        child = self.bundle("issuer", ["issue"])
        parent = self.bundle("lifecycle", ["issue", "activate"], [child["operation_bundle_id"]])
        child["included_operation_bundle_ids"] = [parent["operation_bundle_id"]]
        self.assertTrue(any("cycle" in error for error in operation_bundle_inclusion_errors([child, parent])))
        child["included_operation_bundle_ids"] = [child["operation_bundle_id"]]
        self.assertTrue(any("cycle" in error for error in operation_bundle_inclusion_errors([child])))

    def test_inclusion_list_is_closed_unique_and_sorted(self):
        child = self.bundle("issuer", ["issue"])
        for invalid in [[], "not-an-array", [None], [child["operation_bundle_id"]] * 2]:
            with self.subTest(invalid=invalid):
                parent = self.bundle("lifecycle", ["issue", "activate"], invalid)
                self.assertTrue(operation_bundle_inclusion_errors([child, parent]))
        other = self.bundle("another_issuer", ["activate"])
        parent = self.bundle("lifecycle", ["issue", "activate"], [child["operation_bundle_id"], other["operation_bundle_id"]])
        self.assertTrue(any("canonical-sorted" in error for error in operation_bundle_inclusion_errors([child, other, parent])))

    def test_transitive_inclusion_is_valid_but_shared_siblings_are_rejected(self):
        child = self.bundle("issuer", ["issue"])
        parent = self.bundle("lifecycle", ["issue", "activate"], [child["operation_bundle_id"]])
        root = self.bundle("complete", ["issue", "activate", "present"], [parent["operation_bundle_id"]])
        self.assertEqual([], operation_bundle_inclusion_errors([child, parent, root]))
        sibling = self.bundle("other", ["issue", "status"], [child["operation_bundle_id"]])
        self.assertTrue(operation_bundle_inclusion_errors([child, parent, sibling]))

    def test_operation_closures_require_exact_error_mapping_coverage(self):
        from tools.checks.check_operation_closures import operation_closures

        catalog = load("registry/contract-registry.json")
        catalog["operation_registry"]["operations"].pop()
        with self.assertRaisesRegex(ValueError, "error mappings"):
            operation_closures(catalog)

    def test_inclusion_is_part_of_bundle_closure(self):
        from tools.checks.check_operation_closures import bundle_closures

        child = self.bundle("issuer", ["issue"])
        parent = self.bundle("lifecycle", ["issue", "activate"])
        before = bundle_closures({"operation_registry": {"operation_bundles": [child, parent]}})
        parent["included_operation_bundle_ids"] = [child["operation_bundle_id"]]
        after = bundle_closures({"operation_registry": {"operation_bundles": [child, parent]}})
        self.assertNotEqual(before, after)


# --- Suite section: test_session_and_receipt_boundaries ---
"""Cross-check credential roles, retry evidence and signed request projections."""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jsonschema import Draft202012Validator
from tools.artifact_lint.core import Lint, canonical_json, check_json_instance_against_schema


TEST_SESSION_AND_RECEIPT_BOUNDARIES_ROOT = Path(__file__).resolve().parents[3] / "spec/v1/artifacts"


def read(name):
    return json.loads((TEST_SESSION_AND_RECEIPT_BOUNDARIES_ROOT / (name + ".json")).read_text(encoding="utf-8"))


class SessionAndReceiptBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = read("registry/operation-registry")
        cls.ops = {v["operation"]: v for v in cls.catalog["operations"]}

    def test_erasure_holder_separation(self):
        def security(name):
            return self.ops["ak.gate.account.erasure_request." + name + ".v1"]["http_binding"]["security"]
        self.assertEqual(security("command.create"), [
            {"SessionGrantAuth": [], "DpopProof": []}, {"AccountHandoffAuth": [], "DpopProof": []}])
        self.assertEqual(security("command.recover"), [])
        self.assertEqual(security("resource.get"), [{"ErasureStatusAuth": [], "DpopProof": []}])
        operations = read("schemas/account-operations.schema")["$defs"]["account_handoff_response_body"]
        self.assertNotIn("allowed_operations", operations["properties"])
        upper = read("registry/contract-registry")["operation_registry"]["account_handoff_grant_operations"]
        self.assertCountEqual(upper, [name for name, row in self.ops.items()
                                     if any("AccountHandoffAuth" in auth for auth in
                                            row.get("http_binding", {}).get("security", []))])
        self.assertEqual(len(upper), 7)

    def test_exact_session_alternatives(self):
        for operation in (
            "gate.account.command.logout", "gate.account.session_grant.command.revoke",
            "gate.account.device_pairing.command.approve",
            "gate.account.device_pairing.command.claim_code",
            "edge.push.device_registration.command.register", "edge.push.device_registration.command.unregister",
            "self.applet.configuration.command.submit",
        ):
            with self.subTest(operation=operation):
                self.assertEqual(self.ops[f"ak.{operation}.v1"]["http_binding"]["security"],
                                 [{"SessionGrantAuth": [], "DpopProof": []}])

    def test_recovery_only(self):
        scopes = self.catalog["recovery_session_operations"]
        self.assertEqual(scopes, sorted(set(scopes)))
        self.assertNotIn("ak.self.security_transaction.command.continue.v1", scopes)
        for operation in scopes:
            self.assertTrue(operation.startswith("ak.self."))
            self.assertIn({"SessionGrantAuth": [], "DpopProof": []},
                          self.ops[operation]["http_binding"]["security"])
        cooldown = read("schemas/recovery-policy.schema")["properties"]["cooldown_ms"]
        validator = Draft202012Validator(cooldown)
        for delay in [0, 899999]:
            self.assertTrue(validator.is_valid(delay))
        for delay in [-1, 900000, 3600000]:
            self.assertFalse(validator.is_valid(delay))
        summary = read("schemas/recovery-receipt.schema")["properties"]["proof_summary"]
        self.assertEqual(summary["$ref"], "./recovery-session.schema.json#/$defs/proof_summary")

    def test_installed_registration(self):
        objects = read("schemas/push-operations.schema")["$defs"]
        self.assertIn("request_id", objects["push_register_device_request_body"]["required"])
        revoke = objects["push_unregister_device_request_body"]
        self.assertIn("event", objects["push_register_device_request_body"]["required"])
        self.assertEqual(revoke["required"], ["push_registration_handle", "event"])
        self.assertEqual(list(revoke["properties"]), ["push_registration_handle", "event"])
        self.assertFalse(revoke["additionalProperties"])

    def test_exact_replay(self):
        for name, mechanism in [
            ("self.keys.keypackages.command.claim", "idempotency_key"),
            ("self.keys.keypackages.command.revoke", "canonical_hash"),
            ("self.keys.keypackages.command.consume", "object_id"),
            ("edge.push.device_registration.command.register", "request_id"),
            ("edge.push.device_registration.command.unregister", "object_id"),
        ]:
            op = self.ops[f"ak.{name}.v1"]
            self.assertIs(op["retry_safe"], True)
            self.assertEqual(op["idempotency_mechanism"], mechanism)
            if name == "self.keys.keypackages.command.claim":
                self.assertEqual(op["idempotency_carrier"], {"kind": "header", "header_name": "Idempotency-Key"})
                self.assertTrue(op["uncertain_outcome"]["requires_same_request_identity_and_canonical_intent"])
            self.assertEqual(op["uncertain_outcome"]["strategy"], "replay_same_operation")
            self.assertEqual(op["uncertain_outcome"]["operation"], op["operation"])

    def test_refresh_has_one_predecessor_source_for_both_branches(self):
        defs = read("schemas/service-operation-dtos.schema")["$defs"]
        for role in ("Human", "Agent"):
            branch = defs[role + "SessionGrantRefreshRequestBody"]
            self.assertFalse(branch["additionalProperties"])
            self.assertNotIn("session_grant", branch["properties"])

    def test_pairing_routes_preserve_mount_and_separate_authority(self):
        for station, gate in [
            ("https://station.example", "https://station.example"),
            ("https://station.example/a", "https://station.example/b"),
            ("https://station.example/app", "https://issuer.example/auth"),
        ]:
            for trail in ("", "/"):
                base = gate + "/_arkret/gate/account" + trail
                for operation, suffix in [
                    ("device_pairing.command.create", "/device-pairings"),
                    ("device_pairing.command.claim_code", "/device-pairings/claim-code"),
                    ("device_pairing.command.approve", "/device-pairings/approve"),
                ]:
                    path = self.ops["ak.gate.account." + operation + ".v1"]["http"].split()[1]
                    self.assertEqual(gate + path, base.rstrip("/") + suffix)
                path = self.ops["ak.open.device_pairing.read.resolve.v1"]["http"].split()[1]
                self.assertEqual(station + path, station + "/_arkret/open/device-pairings/resolve")
        schema = read("schemas/device-pairing.schema")["$defs"]
        self.assertEqual(set(schema["device_pairing_code_claim_response_body"]["properties"]),
                         {"bootstrap", "target_proof", "candidate_pop"})

    def test_recovery_replay_projects_one_immutable_terminal(self):
        kat = read("fixtures/security-transaction-resilience-fixture")["single_submit_recovery_kat"]
        full = kat["expected_outcome"]
        request = kat["receipt"]
        self.assertNotIn("terminal_receipt", kat["completion_request"])
        self.assertEqual(request["transaction_id"], kat["completion_request"]["transaction_id"])
        self.assertEqual(kat["receipt_digest"], kat["completion_request"]["receipt_digest"])
        create = dict(full)
        self.assertEqual(create.pop("recovery_receipt"), request)
        ref = "schemas/security-transaction.schema.json#/$defs/recovery_create_response_body"
        for body, expected in [(create, True), (full, False)]:
            lint = Lint()
            check_json_instance_against_schema(lint, TEST_SESSION_AND_RECEIPT_BOUNDARIES_ROOT / "fixtures/security-transaction-resilience-fixture.json",
                                               "create", ref, body)
            self.assertEqual(not lint.errors, expected, lint.errors)
        self.assertEqual(dict(create, recovery_receipt=request), full)
        attestation = dict(create["completion_attestation"])
        proof = attestation.pop("signature_proof")
        self.assertEqual(attestation["terminal_receipt_digest"],
                         "sha256:" + hashlib.sha256(canonical_json(request).encode()).hexdigest())
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(33, 65))).public_key()
        signature = base64.urlsafe_b64decode(proof["signature"] + "==")
        prefix = b"ak.completion_attestation_signature.v1\n"
        message = prefix + canonical_json(attestation).encode()
        key.verify(signature, message)
        with self.assertRaises(InvalidSignature):
            key.verify(bytes([signature[0] ^ 1]) + signature[1:], message)
        with self.assertRaises(InvalidSignature):
            key.verify(signature, prefix + canonical_json(dict(attestation, new_device_generation="0")).encode())

    def test_consume_projection_is_bound_to_the_original_method(self):
        fixture = read("fixtures/keypackage-write-transcript-fixture")
        case = next(c for c in fixture["cases"] if "signed_receipt" in c)
        output = case["self_consume_response"]
        receipt = case["signed_receipt"]
        self.assertEqual(dict(output["consume_receipt"], recipient_durable_receipt=receipt["recipient_durable_receipt"]), receipt)
        raw = lambda value: base64.urlsafe_b64decode(value + "==")
        method = output["consume_signing_key"]
        self.assertEqual(method["verification_method"], receipt["signature"]["verification_method"])
        self.assertEqual(method["public_key_base64url"], fixture["station_test_key"]["public_key"])
        signature = raw(receipt["signature"]["signature"])
        transcript = raw(case["signing_input_base64url"])
        projected = dict(output["consume_receipt"])
        proof = projected.pop("signature")
        original = receipt["recipient_durable_receipt"]
        kid = proof["verification_method"]

        def signing_input(request):
            restored = dict(projected, recipient_durable_receipt=request)
            return (restored["domain"] + "\n" + canonical_json(restored)).encode()

        self.assertEqual(signing_input(original), transcript)
        for same_method in (False, True):
            # Claim, first consume and replay can share a timestamp and even a kid.
            versions = [
                (kid if same_method else "did:webvh:claim#k", fixture["agent_upload_test_key"]["public_key"]),
                (kid, method["public_key_base64url"]),
                (kid if same_method else "did:webvh:successor#k", fixture["test_key"]["public_key"]),
            ]
            for cut, (identifier, public) in enumerate(versions):
                with self.subTest(same_method=same_method, cut=cut):
                    key = Ed25519PublicKey.from_public_bytes(raw(public))
                    if cut != 1:
                        with self.assertRaises(InvalidSignature):
                            key.verify(signature, signing_input(original))
                        continue
                    self.assertEqual(identifier, kid)
                    key.verify(signature, signing_input(original))
                    with self.assertRaises(InvalidSignature):
                        key.verify(signature, signing_input(dict(original, mls_epoch="2")))
                    with self.assertRaises(InvalidSignature):
                        key.verify(signature, signing_input(None))

    def test_single_recipient_proof(self):
        cases = {item["name"]: item for item in
                 read("fixtures/keypackage-write-transcript-fixture")["cases"]}
        receipt = cases["consume_receipt_single_source_coordinates"]["signed_receipt"]
        request = receipt["recipient_durable_receipt"]
        self.assertNotIn("claim_id", receipt)
        self.assertIn("claim_id", request)
        self.assertEqual(request["signature"]["signature"], cases["consume_single_claim"]["signature"])
        self.assertNotEqual(receipt["signature"]["verification_method"], request["signature"]["verification_method"])
        canonical = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(receipt["request_digest"], "sha256:" + hashlib.sha256(canonical).hexdigest())
        defs = read("schemas/keypackage-operations.schema")["$defs"]
        self.assertEqual(set(defs["signature"]["properties"]), {"verification_method", "signature"})
        self.assertNotIn("signature_algorithm", defs["signature"]["properties"])
        for name, field in (("keypackages_upload_request_body", "endpoint_signature"),
                            ("keypackages_revoke_request_body", "signature")):
            self.assertNotIn(field, defs[name]["properties"])
            self.assertFalse(defs[name]["additionalProperties"])
        for name in ("recipient_mls_durable_receipt", "keypackage_consume_receipt"):
            field = "signature"
            self.assertEqual(defs[name]["properties"][field]["$ref"], "#/$defs/signature")


# --- Suite section: test_session_budget ---
"""Mutation and independent arithmetic checks for the session budget contract."""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.artifact_lint import identity_and_authz as gate


class SessionBudgetTest(unittest.TestCase):
    def check(self, filename=None, mutate=None):
        original = gate.load_json

        def load(lint, path):
            data = copy.deepcopy(original(lint, path))
            if path.name == filename:
                mutate(data)
            return data

        with patch.object(gate, 'load_json', load):
            lint = gate.Lint()
            gate.check_session_budget(lint)
            return lint.errors

    def change_case(self, name, mutate):
        return self.check(gate.SESSION_BUDGET_FIXTURE.name, lambda data: mutate(next(row for row in data['predicate_cases'] if row['name'] == name)))

    def change_lifecycle(self, name, mutate):
        return self.check(gate.SESSION_BUDGET_FIXTURE.name, lambda data: mutate(next(row for row in data['lifecycle_cases'] if row['name'] == name)))

    def test_current_contract_and_executable_matrix(self):
        self.assertEqual(self.check(), [])

    def test_deadline_cannot_be_inclusive(self):
        self.assertTrue(self.change_case('session_boundary', lambda row: row.update(expected_predicate='match')))

    def test_refresh_cannot_replace_original_start(self):
        self.assertTrue(self.change_case('refresh_keeps_start', lambda row: row['facts']['session'].update(started_at='2026-10-19T10:59:00.000Z')))

    def test_wrong_station_is_not_a_verified_match(self):
        self.assertTrue(self.change_case('wrong_station', lambda row: row.update(expected_predicate='match')))

    def test_missing_session_is_not_sessionless(self):
        self.assertTrue(self.change_case('missing_session_facts', lambda row: row['context'].update(auth_branch='registered_sessionless')))

    def test_explicit_wrong_dependency_class_is_unknown(self):
        data = gate.load_json(gate.Lint(), gate.SESSION_BUDGET_FIXTURE)
        case = next(row for row in data['predicate_cases'] if row['expected_predicate'] == 'match')
        self.assertEqual(gate.predicate(case), 'match')
        case['constraint']['evaluation_class'] = 'external'
        self.assertEqual(gate.predicate(case), 'unknown')

    def test_sessionless_cannot_remove_grant_budget(self):
        self.assertTrue(self.change_case('sessionless_grant_expired', lambda row: row.update(expected_predicate='not_applicable')))

    def test_unknown_deny_cannot_be_bypassed_by_another_grant(self):
        self.assertTrue(self.change_case('clock_overlap', lambda row: row['expected_by_effect'].update(deny=['Denied', 'Allowed'])))

    def test_revoked_session_cannot_use_another_grant(self):
        self.assertTrue(self.change_case('session_revoked', lambda row: row['expected_by_effect'].update(allow=['Denied', 'Allowed'])))

    def test_refresh_cannot_revive_expired_session(self):
        self.assertTrue(self.change_lifecycle('terminal_then_refresh', lambda row: row['expected_state'].update(active=True)))

    def test_local_grant_failure_cannot_log_out_session(self):
        self.assertTrue(self.change_lifecycle('local_grant_failure_not_logout', lambda row: row['expected_state'].update(active=False)))

    def test_missing_case_is_not_coverage(self):
        self.assertTrue(self.check(gate.SESSION_BUDGET_FIXTURE.name, lambda data: data['predicate_cases'].pop()))

    def test_missing_effect_is_not_coverage(self):
        self.assertTrue(self.change_case('grant_valid', lambda row: row['expected_by_effect'].pop('require_review')))

    def test_removed_activity_contract_is_rejected(self):
        self.assertTrue(self.check('contract-registry.json', lambda data: data['capability_action_registry']['constraint_evaluation_contract']['session_budget_contract'].update(activity_actions=[])))

    def test_external_session_state_cannot_be_cached_as_stateless(self):
        self.assertTrue(self.check('contract-registry.json', lambda data: data['capability_action_registry']['constraint_evaluation_contract']['session_budget_contract']['evaluation_class'].update(max_session_duration_ms='stateless')))

    def test_fixture_is_required_by_core(self):
        self.assertTrue(self.check('conformance-profiles.json', lambda data: data['profile_requirements']['ak.profile.core_event_store.v1']['required_fixtures'].remove(gate.SESSION_BUDGET_FIXTURE.name)))

    def test_fixed_elapsed_ms_arithmetic_has_independent_known_answers(self):
        examples = [
            ('2026-01-31T12:00:00.000Z', 2592000000, '2026-03-02T12:00:00.000Z'),
            ('2024-02-29T12:00:00.000Z', 31536000000, '2025-02-28T12:00:00.000Z'),
            ('2026-01-31T12:00:00.000Z', 1500, '2026-01-31T12:00:01.500Z'),
            ('2026-03-08T00:00:00.000Z', 86400000, '2026-03-09T00:00:00.000Z'),
            ('2026-10-19T10:00:00.000Z', 0, '2026-10-19T10:00:00.000Z'),
        ]
        for start, duration_ms, expected in examples:
            with self.subTest(start=start, duration_ms=duration_ms):
                self.assertEqual(gate.add_duration(gate.instant(start), duration_ms), gate.instant(expected))
        with self.assertRaises(OverflowError):
            gate.add_duration(gate.instant('2026-10-19T08:00:00.000Z'), 9007199254740991)
        for bad in (-1, 9007199254740992, 1.5, 'P', 'PT', 'P1M', 'P1Y', True):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    gate.add_duration(gate.instant('2026-10-19T08:00:00.000Z'), bad)


# --- Suite section: test_station_entry ---
"""Station discovery, pre-session holder proof and durable quota examples."""

import json
import unittest
from copy import deepcopy

from tools.artifact_lint.core import ARTIFACTS

EXCHANGE = "ak.gate.station.endpoint_reconfirmation.command.exchange.v1"
REGISTER = "ak.self.endpoint_reconfirmation.command.register.v1"


class UploadLedger:
    """One serialized account or scope ledger. The map is durable across restarts."""

    def __init__(self, ledger, limit=100, slots=2):
        self.ledger, self.limit, self.slots = ledger, limit, slots

    def reserve(self, key, size):
        if key in self.ledger:
            return self.ledger[key] in (("pending", size), ("stored", size))
        if sum(n for _, n in self.ledger.values()) + size > self.limit:
            return False
        if sum(state == "pending" for state, _ in self.ledger.values()) >= self.slots:
            return False
        self.ledger[key] = ("pending", size)
        return True

    def finish(self, key, *, valid=True, retryable=False):
        state, size = self.ledger[key]
        if state != "pending":
            return False
        if valid:
            self.ledger[key] = ("stored", size)
        elif not retryable:
            self.ledger[key] = ("closed", 0)
        return valid

    def reclaim(self, key, hold):
        if not hold and self.ledger[key][0] == "stored":
            self.ledger[key] = ("closed", 0)


class StationEntry(unittest.TestCase):
    def test_exchange_is_owned_by_station(self):
        registry = json.loads((ARTIFACTS / "registry/contract-registry.json").read_text("utf8"))["operation_registry"]
        operations = {row["operation"]: row for row in registry["operations"]}
        self.assertEqual(len(operations), len(registry["operations"]))
        path = "/_arkret/gate/station/endpoint-reconfirmations/exchange"
        self.assertEqual([row["http"] for row in operations.values()
                          if row["http"].endswith("/endpoint-reconfirmations/exchange")], ["POST " + path])
        op = operations[EXCHANGE]
        self.assertEqual(op["http"], "POST " + path)
        self.assertEqual(op["idempotency_mechanism"], "idempotency_key")
        self.assertTrue(op["http_binding"]["x-arkret-auth"]["proof_in_body"])
        self.assertEqual(op["http_binding"]["security"], [])
        members = [bundle["operation_bundle_id"] for bundle in registry["operation_bundles"]
                   for member in bundle["members"] if member["operation"] == EXCHANGE]
        self.assertEqual(members, ["ak.operation_bundle.station.core_base.v1"])
        for account in ("https://login.example", "https://host.example/auth"):
            station = "https://host.example/chat"
            for name in (EXCHANGE, REGISTER, "ak.gate.account.command.register.v1"):
                route = operations[name]["http"].split()[1]
                base = account if route.startswith("/_arkret/gate/account/") else station
                self.assertTrue((base + route).startswith((account if name.startswith("ak.gate.account.") else station) + "/_arkret/"))
        schema = json.loads((ARTIFACTS / "schemas/endpoint-auth-bundle.schema.json").read_text("utf8"))
        required = schema["$defs"]["endpoint_reconfirmation_exchange_request_body"]["required"]
        self.assertTrue({"holder_signature", "nonce", "issued_at"}.issubset(required))

    def test_reservation_restart_expiry_and_late_patch(self):
        ledger = UploadLedger({})
        self.assertTrue(ledger.reserve("a", 60))
        self.assertTrue(ledger.reserve("a", 60))
        self.assertFalse(ledger.reserve("a", 61))
        self.assertFalse(ledger.reserve("b", 60))
        ledger.finish("a", valid=False, retryable=True)
        ledger = UploadLedger(deepcopy(ledger.ledger))
        self.assertFalse(ledger.reserve("b", 60))
        self.assertTrue(ledger.reserve("empty", 0))
        self.assertFalse(ledger.reserve("c", 1))
        self.assertTrue(ledger.finish("empty"))
        ledger.finish("a", valid=False)
        self.assertFalse(ledger.finish("a"))
        self.assertTrue(ledger.reserve("b", 60))
        self.assertTrue(ledger.finish("b"))
        self.assertFalse(ledger.finish("b", valid=False))
        ledger.reclaim("b", hold=True)
        self.assertFalse(ledger.reserve("c", 60))
        ledger.reclaim("b", hold=False)
        self.assertTrue(ledger.reserve("c", 60))


class SelectorMatrixTests(unittest.TestCase):
    proofs = {"signature", "signature-input"}
    selectors = {"session": {"authorization", "dpop"}, "service": {"source-service-id"},
                 "managed_device": {"arkret-managed-device"}}
    issue = "ak.gate.account.session_grant.command.issue.v1"
    exchange = "ak.gate.account.authentication_handoff.exchange.create.v1"
    pairing = "ak.open.device_pairing.read.resolve.v1"

    @classmethod
    def setUpClass(cls):
        from tools.artifact_lint.core import TOOLS_ROOT
        from tools.tests.contracts.test_http_admission_and_continuation import EDGE, OPS, read

        cls.fixture = EDGE["http_selectors"]
        cls.operations = OPS
        cls.transport = json.loads((TOOLS_ROOT / "data/registries/authentication-branches.json").read_text())["transport"]
        cls.managed = read("registry/applet-managed-authority-registry.json")["device_authentication"]
        cls.contract = read("registry/contract-registry.json")["http_signature_contract_registry"]

    def select(self, name, headers, *, presign=False, high=False):
        """Select a transport branch before proof processing or nonce reservation."""
        security = self.operations[name]["http_binding"]["security"]
        allowed = _http_sig_gate.http_selector_groups(security)
        headers = {h.lower() for h in headers}
        deny = [401, "unauthenticated", None]
        missing = [401, "unauthenticated", "http_signature_required"]
        if any(h.startswith(("arkret-", "x-arkret-")) and h not in {"arkret-managed-device", "x-arkret-wait-for"}
               for h in headers):
            return deny
        groups = {g for g, names in self.selectors.items() if names & headers}
        if (len(groups) > 1 or (name == "ak.self.agent.resource.get.v1" and "destination-service-id" in headers
                                and groups & {"session", "managed_device"})):
            return deny
        if presign:
            if "presign" in allowed and "authorization" in headers:
                return [400, "invalid_request", "param_invalid"]
            return "presign" if "presign" in allowed and not groups else deny
        high = high and name.startswith("ak.self.") and "session" in allowed
        if not groups:
            if headers & self.proofs:
                return deny
            if not security or name == self.pairing:
                return "anonymous"
            if len(allowed) == 1 and ("service" in allowed or high):
                return missing
            return deny
        group, = groups
        if group not in allowed:
            return deny
        if group == "session":
            if not high:
                if name == self.exchange and "authorization" in headers:
                    return deny
                if "dpop" not in headers or ("authorization" not in headers and name not in {self.issue, self.exchange}):
                    return deny
                return group
            if "dpop" in headers:
                return deny
        return group if self.proofs <= headers else missing

    def test_all_transport_branches(self):
        from itertools import combinations

        _http_sig_gate.verify_http_selectors(list(self.operations.values()), self.transport, self.managed, self.contract)
        f = self.fixture
        self.assertEqual(len(self.operations), f["operations"])
        self.assertEqual(sum(not op["http_binding"]["security"] for op in self.operations.values()), f["public"])
        for name, op in self.operations.items():
            schemes = {key for row in self.transport if name in row["operations"] for key in row["security_schemes"]}
            with self.subTest(operation=name):
                anonymous = not schemes or name == self.pairing
                only_signed = all("HttpMessageSignature" in b for b in op["http_binding"]["security"])
                missing = "anonymous" if anonymous else f["missing_signature"] if only_signed else f["mixed"]
                self.assertEqual(self.select(name, set()), missing)
                self.assertEqual(self.select(name, self.proofs), f["mixed"])
                for left, right in combinations(self.selectors.values(), 2):
                    self.assertEqual(self.select(name, left | right | self.proofs), f["mixed"])
                for group, scheme in (("session", "DpopProof"), ("service", "SourceServiceId"),
                                      ("managed_device", "ManagedDeviceMetadata")):
                    headers = self.selectors[group].copy()
                    if group != "session":
                        headers.update(self.proofs)
                    elif name == self.exchange:
                        headers.remove("authorization")
                    self.assertEqual(self.select(name, headers), group if scheme in schemes else f["mixed"])
                    for header in f["unsupported_headers"]:
                        self.assertEqual(self.select(name, headers | {header}), f["mixed"])
                        self.assertEqual(self.select(name, {header}), f["mixed"])
                    if group != "session" and scheme in schemes:
                        for proof in self.proofs:
                            self.assertEqual(self.select(name, headers - {proof}), f["missing_signature"])
                if "SessionGrantAuth" in schemes and name.startswith("ak.self."):
                    headers = {"authorization", "X-Arkret-Wait-For"} | self.proofs
                    self.assertEqual(self.select(name, headers, high=True), "session")
                    self.assertEqual(self.select(name, headers | {"DPoP"}, high=True), f["mixed"])
                    self.assertEqual(self.select(name, headers - self.proofs, high=True), f["missing_signature"])
                if "PresignParam" in schemes:
                    self.assertEqual(self.select(name, set(), presign=True), "presign")
                    self.assertEqual(self.select(name, {"Authorization"}, presign=True), [400, "invalid_request", "param_invalid"])
                    for header in ("Source-Service-ID", "Arkret-Managed-Device"):
                        self.assertEqual(self.select(name, {header}, presign=True), f["mixed"])
        self.assertEqual(self.select(self.issue, {"DPoP"}), "session")
        material = "ak.self.realm_actor.material.read.resolve.v1"
        self.assertEqual(self.select(material, {"Arkret-Managed-Device"} | self.proofs), f["mixed"])
        with self.assertRaisesRegex(ValueError, "managed Device"):
            _http_sig_gate.verify_http_selectors(list(self.operations.values()), self.transport,
                                                 dict(self.managed, operations=[material]), self.contract)

    def test_issuer_selector_and_disclosure(self):
        from tools.tests.contracts.test_http_admission_and_continuation import read

        name = "ak.self.agent.resource.get.v1"
        case = read("fixtures/auth-session-proof-fixture.json")["issuer_projection"]
        home, owner = case["home"], case["authority"]
        self.assertNotEqual(home, owner)
        service = {"source-service-id", "destination-service-id"} | self.proofs
        self.assertEqual(self.select(name, service), "service")
        for header in ("authorization", "dpop", "arkret-managed-device"):
            for head in ("source-service-id", "destination-service-id"):
                self.assertEqual(self.select(name, {head, header} | self.proofs, high=True), self.fixture["mixed"])

        def read_projection(source, *, role="issuer", registered=True, agent=True, born=True,
                            station=home, controller_station=home, agent_owner=owner, controller_owner=owner,
                            query=1, readable=True, trusted=True, covered=True):
            if role == "issuer" and query and not covered:
                return 401, "http_signature_invalid"
            if not trusted:
                return 403, "capability_denied"
            if query not in (0, 1):
                return 400, "query_invalid"
            if role != "issuer":
                return (400, "param_invalid") if query else (200, role)
            if not registered:
                return 404, "not_found"
            if not readable:
                return 503, "revision_unavailable"
            if not (agent and born and station == controller_station == home and source == agent_owner == controller_owner):
                return 404, "not_found"
            return 200, "evaluated" if query else "issuer"

        for change in (dict(registered=False), dict(agent=False), dict(born=False), dict(station=owner),
                       dict(controller_station=owner), dict(agent_owner=home), dict(controller_owner=home)):
            self.assertEqual(read_projection(owner, **change), (404, "not_found"))
        self.assertEqual(read_projection(home), (404, "not_found"))
        self.assertEqual(read_projection(owner, covered=False), (401, "http_signature_invalid"))
        self.assertEqual(read_projection(owner, trusted=False), (403, "capability_denied"))
        self.assertEqual(read_projection(owner, readable=False), (503, "revision_unavailable"))
        self.assertEqual(read_projection(owner), (200, "evaluated"))
        self.assertEqual(read_projection(home, agent_owner=home, controller_owner=home, query=0), (200, "issuer"))
        for role in ("runtime_self", "controller"):
            self.assertEqual(read_projection(None, role=role), (400, "param_invalid"))
            self.assertEqual(read_projection(None, role=role, query=2), (400, "query_invalid"))
            self.assertEqual(read_projection(None, role=role, query=0), (200, role))

    def test_each_triggered_component_is_required(self):
        cases = {
            "service_to_service": {"content-digest", "idempotency-key", "source-trust-domain",
                                   "destination-trust-domain", "provider-id", "mimi-room-uri", "@query"},
            "client_session_pop": {"content-digest", "idempotency-key", "x-arkret-wait-for"},
            "applet_managed_device": {"content-digest", "idempotency-key"},
            "push_gateway_delivery": {"source-trust-domain", "destination-trust-domain", "idempotency-key"},
        }
        for scenario in self.contract["scenarios"]:
            key = scenario["scenario_id"].split(".")[-2]
            operations = scenario["operations"]
            if key == "client_session_pop":
                operations = [n for n, op in self.operations.items() if n.startswith("ak.self.") and
                              any("SessionGrantAuth" in branch for branch in op["http_binding"]["security"])]
            self.assertEqual(len(set(operations)), self.fixture["scenarios"][key])
            base = set(self.contract["common_contract"]["covered_components"]) | set(scenario["additional_covered_components"])
            conditional = {rule["component"] for rule in scenario["conditional_covered_components"]}
            self.assertEqual(conditional, cases[key])

            def check_coverage(covered, triggered):
                required = base | (triggered & conditional)
                return "verified" if required <= covered else [401, "signature_invalid", "http_signature_invalid"]

            for triggered in (set(), cases[key]):
                full = base | triggered
                self.assertEqual(check_coverage(full, triggered), "verified")
                for omitted in full:
                    self.assertEqual(check_coverage(full - {omitted}, triggered), self.fixture["wrong_coverage"])


if __name__ == "__main__":
    unittest.main()
