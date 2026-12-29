from __future__ import annotations

import sys
import unittest


# --- Suite section: test_artifact_prose_section_refs ---
"""The artifact-to-prose section-reference gate, and the prose it made possible.

`patch.schema.json` declared itself the "canonical machine projection of
zh/models/event-and-patch.md §4.2.1" while that section, and the whole §4.2
patch-path block, had been deleted. The markdown link check only reads markdown
links, so a section number written into a canonical artifact's `description` was
never checked at all. These tests pin both halves: the restored grammar section,
and the gate that keeps the citation honest.
"""


import sys
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_ARTIFACT_PROSE_SECTION_REFS_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_ARTIFACT_PROSE_SECTION_REFS_ROOT))

from tools.artifact_lint.core import Lint
from tools.artifact_lint.prose import _artifact_prose_section_citations, check_artifact_prose_section_refs, check_prose_markdown_link_section_refs, check_prose_plain_text_section_refs
from tools.artifact_lint.prose import _PLAIN_PROSE_SECTION_REF_RE, _prose_page_index

SPEC = TEST_ARTIFACT_PROSE_SECTION_REFS_ROOT / "spec" / "v1"
ARTIFACTS = SPEC / "artifacts"
EVENT_AND_PATCH = SPEC / "zh" / "models" / "event-and-patch.md"
PATCH_SCHEMA = ARTIFACTS / "schemas" / "patch.schema.json"
ERROR_CODES = ARTIFACTS / "registry" / "error-code-registry.json"
PROFILES = SPEC / "zh" / "conformance" / "conformance-profiles.md"

HEADING_RE = re.compile(r"^#{1,6}\s+(\d+(?:\.\d+)*)(?:[.．]\s+|\s+|$)")


def numbered_sections(path: Path) -> set[str]:
    return {
        match.group(1)
        for match in map(HEADING_RE.match, path.read_text(encoding="utf-8").splitlines())
        if match
    }


def run_gate() -> list[str]:
    lint = Lint()
    check_artifact_prose_section_refs(lint)
    return lint.errors


def run_prose_gate() -> list[str]:
    lint = Lint()
    check_prose_plain_text_section_refs(lint)
    return lint.errors


def run_link_gate() -> list[str]:
    lint = Lint()
    check_prose_markdown_link_section_refs(lint)
    return lint.errors


class MutateFile:
    """Present a mutation to this process only; never edit the checkout."""

    def __init__(self, path: Path, old: str, new: str) -> None:
        self.path = path
        self.old = old
        self.new = new

    def __enter__(self) -> "MutateFile":
        read_text = Path.read_text
        original = read_text(self.path, encoding="utf-8")
        assert self.old in original, f"mutation anchor missing in {self.path.name}"
        changed = original.replace(self.old, self.new, 1)

        def read_mutation(path, *args, **kwargs):
            if path == self.path:
                return changed
            return read_text(path, *args, **kwargs)

        self.reader = patch.object(Path, "read_text", read_mutation)
        self.reader.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.reader.stop()


class ArtifactProseSectionRefGateTest(unittest.TestCase):
    def test_no_artifact_cites_a_section_that_does_not_exist(self) -> None:
        self.assertEqual([], run_gate())

    def test_a_stale_section_number_turns_the_gate_red(self) -> None:
        with MutateFile(
            ERROR_CODES,
            "See zh/models/event-and-patch.md §4.3.1.",
            "See zh/models/event-and-patch.md §4.9.1.",
        ):
            errors = run_gate()
        self.assertEqual(1, len(errors), errors)
        self.assertIn("§4.9.1", errors[0])
        self.assertIn("event-and-patch.md", errors[0])

    def test_a_bare_section_ref_inherits_the_last_named_file(self) -> None:
        # "models/common-fields.md section 2 ... section 9.8.3" was exactly the
        # shape that hid a reference to a different page's section.
        citations = list(
            _artifact_prose_section_citations(
                "the keyed-set union of models/common-fields.md section 2, "
                "and section 9.8.3 requires the audit view"
            )
        )
        self.assertEqual(
            [("models/common-fields.md", "2"), ("models/common-fields.md", "9.8.3")],
            citations,
        )

    def test_a_string_that_names_no_file_yields_no_citation(self) -> None:
        self.assertEqual(
            [], list(_artifact_prose_section_citations("see section 4.2.1 above"))
        )

    def test_generated_views_are_not_counted_as_separate_findings(self) -> None:
        # contract-registry.json is the source of truth; event-kind-registry.json
        # and schema-registry.json copy its notes. One stale citation must be one
        # finding, not three.
        generated = ARTIFACTS / "registry" / "event-kind-registry.json"
        document = json.loads(generated.read_text(encoding="utf-8"))
        with MutateFile(
            ARTIFACTS / "registry" / "contract-registry.json",
            "models/agent-interaction.md section 1",
            "models/agent-interaction.md section 11",
        ):
            errors = run_gate()
        self.assertEqual(1, len(errors), errors)
        self.assertIn("contract-registry.json", errors[0])


class ProseFilenameTest(unittest.TestCase):
    def test_filename_label_must_match_link(self):
        from tools.artifact_lint.prose_lint import lint_file
        with MutateFile(PROFILES, "](", "](#anchor) [`retired.json`]("):
            self.assertTrue(any(item.code == "LK002" for item in lint_file(PROFILES)))


class ProsePlainTextSectionRefGateTest(unittest.TestCase):
    """`<page> §N` written as plain prose was checked by nothing.

    LK001 reads markdown links; check_artifact_prose_section_refs reads canonical
    artifacts. The conformance-profiles SDK table wrote its whole source column in
    the one shape neither of them sees, and eleven of its citations had rotted.
    """

    def test_no_page_cites_a_sibling_section_that_does_not_exist(self) -> None:
        self.assertEqual([], run_prose_gate())

    def test_a_nonexistent_section_turns_the_gate_red(self) -> None:
        with MutateFile(PROFILES, "conformance-vectors §3.4", "conformance-vectors §3.44"):
            errors = run_prose_gate()
        self.assertEqual(1, len(errors), errors)
        self.assertIn("§3.44", errors[0])
        self.assertIn("conformance-vectors.md", errors[0])

    def test_a_section_that_exists_on_another_page_turns_the_gate_red(self) -> None:
        # encoding.md has §7.1; consent-model.md does not. Citing the right
        # number against the wrong file is the failure the gate exists for.
        self.assertIn("7.1", numbered_sections(SPEC / "zh" / "conformance" / "encoding.md"))
        self.assertNotIn(
            "7.1", numbered_sections(SPEC / "zh" / "identity" / "consent-model.md")
        )
        with MutateFile(PROFILES, "encoding §7.1", "consent-model §7.1"):
            errors = run_prose_gate()
        self.assertEqual(1, len(errors), errors)
        self.assertIn("consent-model.md", errors[0])

    def test_a_markdown_link_is_left_to_the_link_checker(self) -> None:
        # Inside a markdown link the section number is LK001's finding, not this
        # gate's; counting it twice would make one rot look like two.
        page = SPEC / "zh" / "sync" / "api-conventions.md"
        self.assertIn("](", page.read_text(encoding="utf-8"))
        with MutateFile(
            page,
            "[Contact 写链 §2](../identity/contact-and-direct-conversation.md#2-contact-写链回执与-contact-round)",
            "[Contact 写链 §2](../identity/contact-and-direct-conversation.md#99-nope)",
        ):
            self.assertEqual([], run_prose_gate())

    def test_only_a_real_page_name_is_read_as_a_citation(self) -> None:
        """A bare section number after an ordinary word is not a citation.

        The prose frequently uses same-page section references without a file stem.
        Reading those as page citations would flood the gate with findings that name no file.
        """
        pages = _prose_page_index()
        self.assertIn("conformance-vectors", pages)
        for word in ("the", "via", "carry", "handle"):
            self.assertNotIn(word, pages, word)
        matches = [
            (m.group("file"), m.group("section"))
            for m in _PLAIN_PROSE_SECTION_REF_RE.finditer(
                "see the §99.99 and conformance-vectors §3.4"
            )
        ]
        self.assertEqual([("the", "99.99"), ("conformance-vectors", "3.4")], matches)
        # Only the second one names a page, so only it is ever checked.


class ProseMarkdownLinkSectionRefGateTest(unittest.TestCase):
    """The section number inside a markdown link's text was read by nothing.

    The plain-text gate strips markdown links whole and LK001 checks only the
    href, so `[`federation.md` §3.2](../sync/federation.md)` was true as long as
    the file existed. Seven pages cited that section for a covered set and a
    signature window it had not carried since it was reduced to a 39-character
    anchor.
    """

    API_CONVENTIONS = SPEC / "zh" / "sync" / "api-conventions.md"
    CITATION = "[`service-http-binding.md` §8.3](./service-http-binding.md)"

    def test_no_link_text_cites_a_section_that_does_not_exist(self) -> None:
        self.assertEqual([], run_link_gate())

    def test_a_stale_section_in_a_link_text_turns_the_gate_red(self) -> None:
        with MutateFile(
            self.API_CONVENTIONS,
            self.CITATION,
            "[`service-http-binding.md` §8.99](./service-http-binding.md)",
        ):
            errors = run_link_gate()
        self.assertEqual(1, len(errors), errors)
        self.assertIn("§8.99", errors[0])
        self.assertIn("service-http-binding.md", errors[0])

    def test_a_link_text_naming_another_page_turns_the_gate_red(self) -> None:
        """A text that names one page while the href points at another.

        This is how a citation survives its target moving: the reader trusts the
        name, the checker follows the href, and the two stop agreeing.
        """
        with MutateFile(
            self.API_CONVENTIONS,
            self.CITATION,
            "[`federation.md` §8.3](./service-http-binding.md)",
        ):
            errors = run_link_gate()
        self.assertEqual(1, len(errors), errors)
        self.assertIn("federation.md", errors[0])
        self.assertIn("service-http-binding.md", errors[0])

    def test_a_link_to_a_non_prose_target_is_not_read_as_a_citation(self) -> None:
        """Artifact links carry no section numbering of their own."""
        with MutateFile(
            self.API_CONVENTIONS,
            self.CITATION,
            "[`vector-registry.json` §8.99](../../artifacts/registry/vector-registry.json)",
        ):
            self.assertEqual([], run_link_gate())

    def test_the_runner_calls_this_gate(self) -> None:
        source = (TEST_ARTIFACT_PROSE_SECTION_REFS_ROOT / "tools" / "artifact_lint" / "runner.py").read_text(encoding="utf-8")
        self.assertIn("check_prose_markdown_link_section_refs(lint)", source)


class RestoredPatchPathGrammarTest(unittest.TestCase):
    def setUp(self) -> None:
        self.prose = EVENT_AND_PATCH.read_text(encoding="utf-8")
        self.sections = numbered_sections(EVENT_AND_PATCH)
        self.schema = json.loads(PATCH_SCHEMA.read_text(encoding="utf-8"))

    def test_the_grammar_section_the_schema_projects_exists_again(self) -> None:
        for section in ("4.2", "4.2.1", "4.2.2", "4.2.3"):
            self.assertIn(section, self.sections)
        self.assertIn("ABNF", self.prose)

    def test_the_schema_pattern_and_the_prose_state_the_same_bounds(self) -> None:
        property_names = self.schema["propertyNames"]
        self.assertEqual(
            "^[a-z][a-z0-9_]{0,63}(\\.[a-z][a-z0-9_]{0,63}){0,15}$",
            property_names["pattern"],
        )
        self.assertEqual(1024, property_names["maxLength"])
        self.assertIn("`^[a-z][a-z0-9_]{0,63}$`", self.prose)
        self.assertIn("path 最多 16 段，UTF-8 编码后最多 1024 bytes", self.prose)

    def test_the_prose_keeps_the_three_rules_no_regex_can_express(self) -> None:
        self.assertIn("reason_code=patch_path_invalid", self.prose)
        self.assertIn("MUST NOT 走 fallback 路径", self.prose)
        self.assertIn("无 stable-key 列表元素", self.prose)

    def test_the_prose_and_the_schema_point_at_each_other(self) -> None:
        self.assertIn("patch.schema.json", self.prose)
        self.assertIn(
            "zh/models/event-and-patch.md §4.2.1",
            self.schema["propertyNames"]["$comment"],
        )

    def test_atomicity_is_claimed_by_exactly_one_section(self) -> None:
        """§4.3.1 already owned patch atomicity; §4.4 must not be re-added."""
        self.assertIn("4.3.1", self.sections)
        self.assertNotIn("4.4", self.sections)
        self.assertEqual(
            1, self.prose.count("单次原子写入"), "patch atomicity has two prose homes"
        )


# --- Suite section: test_decision_point_case_gate ---
"""Tests for the SDK decision-point-to-fixture-case reachability gate.

Each mutation breaks one link from a declared decision point to a runnable case.

The probe tree is deliberately tiny: one clause, two decision points, one vector,
one carrier. That keeps each mutation about one link rather than about the shape
of the committed spec, which the baseline test covers separately.
"""


import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_DECISION_POINT_CASE_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_DECISION_POINT_CASE_GATE_ROOT))

from tools.artifact_lint import decision_point_cases as _decision_point_gate
from tools.artifact_lint.core import Lint

CLAUSE = "AK-SDK-777"
VECTOR = "ak.vector.probe.admission_fails_closed.v1"
CARRIER = "probe-carrier-fixture.json"
OTHER = "probe-unrelated-fixture.json"
FIRST = "the_request_is_refused_before_any_write"
SECOND = "the_refusal_leaves_no_partial_state"

RULE = "a case names the decision point it observes and carries a non-empty expected result"


def vector_registry() -> dict:
    return {
        "vectors": [
            {
                "vector": VECTOR,
                "status": "active",
                "domain": "probe",
                "applies_to_fixtures": [CARRIER],
                "description": "probe",
                "source_refs": [f"spec/v1/artifacts/fixtures/{CARRIER}"],
            }
        ],
    }


def contract() -> dict:
    return {
        "sdk_conformance_contract": {
            "contract_version": "1",
            "decision_point_case_rule": RULE,
            "clauses": [
                {
                    "clause_id": CLAUSE,
                    "required_evidence": ["vector_result"],
                    "vector_evidence": {
                        "vectors": [VECTOR],
                        "decision_points": [
                            {
                                "id": FIRST,
                                "requirement": "the request is refused before any write",
                                "vectors": [VECTOR],
                            },
                            {
                                "id": SECOND,
                                "requirement": "the refusal leaves no partial state",
                                "vectors": [VECTOR],
                            },
                        ],
                    },
                }
            ],
        },
    }


def carrier() -> dict:
    return {

        "runner": {"kind": "named_suite", "entrypoint": "ak.suite.probe.admission.v1"},
        "covers_vectors": [VECTOR],
        "cases": [
            {
                "case_id": "a_refused_request_never_reaches_the_writer",
                "covers_decision_points": [f"{CLAUSE}/{FIRST}"],
                "expected": {"outcome": "rejected", "writes": 0},
            },
            {
                "case_id": "a_refusal_leaves_the_prior_state_untouched",
                "covers_decision_points": [f"{CLAUSE}/{SECOND}"],
                "expected": {"state_after": "unchanged"},
            },
        ],
    }


def unrelated() -> dict:
    return {

        "runner": {"kind": "inline_cases"},
        "cases": [{"case_id": "something_else", "expected": {"ok": True}}],
    }


def contract_with_required_cases() -> dict:
    document = contract()
    point = document["sdk_conformance_contract"]["clauses"][0]["vector_evidence"][
        "decision_points"
    ][0]
    point["required_case_refs"] = [
        {"fixture_ref": f"fixtures/{CARRIER}", "case_id": "a_refused_request_never_reaches_the_writer"},
        {"fixture_ref": f"fixtures/{CARRIER}", "case_id": "the_same_refusal_is_visible_to_the_cache"},
    ]
    return document


def carrier_with_required_cases() -> dict:
    document = carrier()
    document["cases"].append(
        {
            "case_id": "the_same_refusal_is_visible_to_the_cache",
            "covers_decision_points": [f"{CLAUSE}/{FIRST}"],
            "expected": {"cache_writes": 0},
        }
    )
    return document


class DecisionPointCaseGateTest(unittest.TestCase):
    def run_gate(
        self,
        *,
        contract_document: dict | None = None,
        vectors: dict | None = None,
        fixtures: dict[str, dict] | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "spec" / "v1" / "artifacts"
            for name in ("registry", "fixtures", "profiles"):
                (artifacts / name).mkdir(parents=True)

            def dump(path: Path, body: dict) -> None:
                path.write_text(
                    json.dumps(body, ensure_ascii=False), encoding="utf-8", newline="\n"
                )

            dump(
                artifacts / "profiles" / "conformance-profiles.json",
                contract() if contract_document is None else contract_document,
            )
            dump(
                artifacts / "registry" / "vector-registry.json",
                vector_registry() if vectors is None else vectors,
            )
            supplied = {CARRIER: carrier()} if fixtures is None else fixtures
            for name, body in supplied.items():
                dump(artifacts / "fixtures" / name, body)

            lint = Lint()
            with mock.patch.object(_decision_point_gate, "ARTIFACTS", artifacts):
                _decision_point_gate.check_sdk_decision_point_cases(lint)
            return lint.errors

    def assertRedWith(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in error for error in errors), errors)

    # ---------------------------------------------------------------- baseline

    def test_the_probe_tree_passes(self) -> None:
        self.assertEqual(self.run_gate(), [])

    def test_the_committed_spec_passes(self) -> None:
        lint = Lint()
        _decision_point_gate.check_sdk_decision_point_cases(lint)
        self.assertEqual(lint.errors, [])

    # ------------------------------------------------------------- a case is missing

    def test_a_deleted_case_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"] = [body["cases"][0]]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, f"{CLAUSE}.{SECOND} is reached by no fixture case")

    def test_a_carrier_with_no_cases_at_all_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"] = []
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, f"{CLAUSE}.{FIRST} is reached by no fixture case")
        self.assertRedWith(errors, f"{CLAUSE}.{SECOND} is reached by no fixture case")

    def test_a_clause_declaring_a_new_point_without_a_case_turns_the_gate_red(self) -> None:
        document = contract()
        points = document["sdk_conformance_contract"]["clauses"][0]["vector_evidence"][
            "decision_points"
        ]
        points.append(
            {"id": "a_third_thing", "requirement": "a third thing", "vectors": [VECTOR]}
        )
        errors = self.run_gate(contract_document=document)
        self.assertRedWith(errors, f"{CLAUSE}.a_third_thing is reached by no fixture case")

    # --------------------------------------------------------- the case is misfiled

    def test_a_case_in_a_fixture_that_carries_no_such_vector_turns_the_gate_red(self) -> None:
        stripped = carrier()
        moved = stripped["cases"].pop()
        other = unrelated()
        other["cases"].append(moved)
        errors = self.run_gate(fixtures={CARRIER: stripped, OTHER: other})
        self.assertRedWith(errors, "carries none")
        self.assertRedWith(errors, f"{CLAUSE}.{SECOND} is reached by no fixture case")

    def test_a_case_naming_an_undeclared_decision_point_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"][1]["covers_decision_points"] = [f"{CLAUSE}/a_point_nobody_declares"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "does not declare")

    def test_a_case_naming_an_unknown_clause_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"][1]["covers_decision_points"] = [f"AK-SDK-999/{SECOND}"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "does not declare")

    def test_a_malformed_reference_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"][1]["covers_decision_points"] = [SECOND]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "malformed reference")

    def test_a_decision_point_whose_vector_is_inactive_turns_the_gate_red(self) -> None:
        registry = vector_registry()
        registry["vectors"][0]["status"] = "deprecated"
        errors = self.run_gate(vectors=registry)
        self.assertRedWith(errors, "carries none")

    # ----------------------------------------------------------- the case is empty

    def test_a_case_with_an_empty_expected_block_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"][1]["expected"] = {}
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "asserts nothing")

    def test_a_case_with_no_expected_block_turns_the_gate_red(self) -> None:
        body = carrier()
        del body["cases"][1]["expected"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "asserts nothing")

    def test_an_unnamed_case_turns_the_gate_red(self) -> None:
        body = carrier()
        del body["cases"][1]["case_id"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "must carry a case_id")

    def test_a_duplicate_case_name_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"][1]["case_id"] = body["cases"][0]["case_id"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "duplicates")

    def test_an_empty_covers_decision_points_list_turns_the_gate_red(self) -> None:
        body = carrier()
        body["cases"][1]["covers_decision_points"] = []
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "must be a non-empty list")

    # ------------------------------------------------------- the suite is unrunnable

    def test_a_carrier_without_a_runner_turns_the_gate_red(self) -> None:
        body = carrier()
        del body["runner"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "declares no runner")

    def test_a_named_suite_without_an_entrypoint_turns_the_gate_red(self) -> None:
        body = carrier()
        del body["runner"]["entrypoint"]
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "ak.suite.*.v1 entrypoint")

    def test_a_named_suite_with_a_tool_specific_entrypoint_turns_the_gate_red(self) -> None:
        body = carrier()
        body["runner"]["entrypoint"] = "pytest::tests/test_admission.py::test_fails_closed"
        errors = self.run_gate(fixtures={CARRIER: body})
        self.assertRedWith(errors, "ak.suite.*.v1 entrypoint")

    # ------------------------------------------------------------- the rule text

    def test_dropping_the_case_rule_turns_the_gate_red(self) -> None:
        document = contract()
        del document["sdk_conformance_contract"]["decision_point_case_rule"]
        errors = self.run_gate(contract_document=document)
        self.assertRedWith(errors, "decision_point_case_rule must state")

    # ------------------------------------------ conjunctive required case refs

    def test_a_complete_required_case_set_passes(self) -> None:
        self.assertEqual(
            self.run_gate(
                contract_document=contract_with_required_cases(),
                fixtures={CARRIER: carrier_with_required_cases()},
            ),
            [],
        )

    def test_deleting_one_required_case_turns_the_gate_red(self) -> None:
        required_names = [
            ref["case_id"]
            for ref in contract_with_required_cases()["sdk_conformance_contract"]["clauses"][0][
                "vector_evidence"
            ]["decision_points"][0]["required_case_refs"]
        ]
        for deleted_name in required_names:
            with self.subTest(deleted_name=deleted_name):
                body = carrier_with_required_cases()
                body["cases"] = [case for case in body["cases"] if case["case_id"] != deleted_name]
                errors = self.run_gate(
                    contract_document=contract_with_required_cases(), fixtures={CARRIER: body}
                )
                self.assertRedWith(errors, "does not resolve to a covered fixture case")

    def test_removing_a_required_case_cover_label_turns_the_gate_red(self) -> None:
        required_names = [
            ref["case_id"]
            for ref in contract_with_required_cases()["sdk_conformance_contract"]["clauses"][0][
                "vector_evidence"
            ]["decision_points"][0]["required_case_refs"]
        ]
        for mutated_name in required_names:
            with self.subTest(mutated_name=mutated_name):
                body = carrier_with_required_cases()
                target = next(case for case in body["cases"] if case["case_id"] == mutated_name)
                del target["covers_decision_points"]
                errors = self.run_gate(
                    contract_document=contract_with_required_cases(), fixtures={CARRIER: body}
                )
                self.assertRedWith(errors, "does not resolve to a covered fixture case")

    def test_a_required_case_fixture_without_a_runner_turns_the_gate_red(self) -> None:
        body = carrier_with_required_cases()
        del body["runner"]
        errors = self.run_gate(
            contract_document=contract_with_required_cases(), fixtures={CARRIER: body}
        )
        self.assertRedWith(errors, "has no valid registered runner")

    def test_a_required_ref_with_an_extra_member_turns_the_gate_red(self) -> None:
        document = contract_with_required_cases()
        refs = document["sdk_conformance_contract"]["clauses"][0]["vector_evidence"][
            "decision_points"
        ][0]["required_case_refs"]
        refs[0]["note"] = "not part of the closed shape"
        errors = self.run_gate(
            contract_document=document, fixtures={CARRIER: carrier_with_required_cases()}
        )
        self.assertRedWith(errors, "exactly fixture_ref and case_id")

    def test_a_duplicate_required_ref_turns_the_gate_red(self) -> None:
        document = contract_with_required_cases()
        refs = document["sdk_conformance_contract"]["clauses"][0]["vector_evidence"][
            "decision_points"
        ][0]["required_case_refs"]
        refs.append(copy.deepcopy(refs[0]))
        errors = self.run_gate(
            contract_document=document, fixtures={CARRIER: carrier_with_required_cases()}
        )
        self.assertRedWith(errors, "duplicates an earlier required reference")

    def test_an_empty_required_case_set_turns_the_gate_red(self) -> None:
        document = contract_with_required_cases()
        document["sdk_conformance_contract"]["clauses"][0]["vector_evidence"][
            "decision_points"
        ][0]["required_case_refs"] = []
        errors = self.run_gate(
            contract_document=document, fixtures={CARRIER: carrier_with_required_cases()}
        )
        self.assertRedWith(errors, "must be a non-empty closed list")

    # ------------------------------------------------ the gate stays honest about itself

    def test_a_case_asserting_the_wrong_thing_still_passes(self) -> None:
        # Documented non-goal, not an oversight: the gate proves reachability,
        # never that the expected result matches the requirement sentence. If
        # this test ever starts failing, the contract rule text has to change
        # with it, because it currently tells readers exactly this.
        body = carrier()
        body["cases"][1]["expected"] = {"outcome": "accepted", "state_after": "rewritten"}
        self.assertEqual(self.run_gate(fixtures={CARRIER: body}), [])

    def test_one_case_may_cover_several_points(self) -> None:
        body = carrier()
        body["cases"] = [
            {
                "case_id": "a_single_transcript_observing_both",
                "covers_decision_points": [f"{CLAUSE}/{FIRST}", f"{CLAUSE}/{SECOND}"],
                "expected": {"outcome": "rejected", "state_after": "unchanged"},
            }
        ]
        self.assertEqual(self.run_gate(fixtures={CARRIER: body}), [])

    def test_a_source_ref_carrier_counts_like_applies_to_fixtures(self) -> None:
        registry = vector_registry()
        del registry["vectors"][0]["applies_to_fixtures"]
        registry["vectors"][0]["scope"] = "universal"
        self.assertEqual(self.run_gate(vectors=registry), [])

    def test_a_wildcard_family_expands_to_its_members(self) -> None:
        document = contract()
        document["sdk_conformance_contract"]["clauses"][0]["vector_evidence"]["vectors"] = [
            "ak.vector.probe.*"
        ]
        self.assertEqual(self.run_gate(contract_document=document), [])

    def test_the_probe_tree_is_not_accidentally_immune(self) -> None:
        # Guards the harness itself: if run_gate stopped reading the fixtures it
        # is handed, every red-path test above would pass for the wrong reason.
        self.assertNotEqual(self.run_gate(fixtures={}), [])


# --- Suite section: test_event_derived_id_prose_lint ---
"""Focused regression tests for Event-derived typed-ID prose."""


import sys
import unittest
from pathlib import Path

TEST_EVENT_DERIVED_ID_PROSE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_EVENT_DERIVED_ID_PROSE_LINT_ROOT))

from tools.artifact_lint.prose import event_derived_uuid_wording_errors


class EventDerivedIdProseLintTest(unittest.TestCase):
    def test_rejects_retired_event_uuid_wording(self) -> None:
        stale = (
            "the reducer materialises it by retyping the event_id UUID; "
            "scope_key is realm:<realm_uuid>; "
            "the target is ak:strand:<uuidv7>"
        )
        self.assertEqual(len(event_derived_uuid_wording_errors(stale)), 3)

    def test_accepts_complete_token_wording_and_producer_uuid(self) -> None:
        current = (
            "the reducer retypes the complete EventId token; "
            "scope_key is realm:<realm_id>, where realm_id is the complete typed token; "
            "a producer-allocated device remains ak:device:<uuidv7>"
        )
        self.assertEqual(event_derived_uuid_wording_errors(current), [])


# --- Suite section: test_full_markdown_example_index_lint ---
"""Mutation tests for the FULL_MARKDOWN_EXAMPLE_SCHEMAS index gate.

The map is an index into prose: it keys a schema by the ordinal of a ```json fence
inside a normative file. Nothing in prose points back at it, so a row whose example
is deleted, renumbered or turned into a non-``json`` fence stops guarding silently —
the lookup in ``check_markdown_full_object_example`` simply misses and that example's
required fields are never checked again. `spec/v1/zh/models/event-and-patch.md` sat in
the map that way: the file carries no ```json fence at all.
"""


import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_FULL_MARKDOWN_EXAMPLE_INDEX_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_FULL_MARKDOWN_EXAMPLE_INDEX_LINT_ROOT))

from tools.artifact_lint import prose as lint_artifacts


EXAMPLE = '```json\n{\n  "kind": "example"\n}\n```\n'


class FullMarkdownExampleIndexLintTest(unittest.TestCase):
    def _lint(self, mapping, root: Path | None = None) -> list[str]:
        lint = lint_artifacts.Lint()
        with patch.object(lint_artifacts, "FULL_MARKDOWN_EXAMPLE_SCHEMAS", mapping):
            if root is None:
                lint_artifacts.check_full_markdown_example_index_resolves(lint)
            else:
                with patch.object(lint_artifacts, "ROOT", root):
                    lint_artifacts.check_full_markdown_example_index_resolves(lint)
        return lint.errors

    def _prose(self, root: Path, body: str) -> str:
        rel = "spec/v1/zh/models/synthetic.md"
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8", newline="\n")
        return rel

    def test_every_committed_row_still_guards_an_object_example(self) -> None:
        self.assertEqual(
            self._lint(lint_artifacts.FULL_MARKDOWN_EXAMPLE_SCHEMAS), []
        )

    def test_a_row_naming_a_prose_file_that_does_not_exist_fails(self) -> None:
        errors = self._lint(
            {"spec/v1/zh/models/no-such-file.md": {1: "schemas/realm.schema.json"}}
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("does not exist", errors[0])

    def test_a_row_indexing_past_the_last_json_block_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = self._prose(root, f"# synthetic\n\n{EXAMPLE}")
            errors = self._lint({rel: {2: "schemas/realm.schema.json"}}, root)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("carries 1 json block(s)", errors[0])

    def test_an_example_demoted_to_a_text_fence_stops_being_a_json_block(self) -> None:
        # This is the shape event-and-patch.md was in: an ABNF ```text fence where the
        # map expected json_block[1]. Only ```json fences are numbered.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = self._prose(root, '# synthetic\n\n```text\n{ "kind": "example" }\n```\n')
            errors = self._lint({rel: {1: "schemas/realm.schema.json"}}, root)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("guards nothing", errors[0])

    def test_a_row_pointing_at_a_non_object_example_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = self._prose(root, '# synthetic\n\n```json\n["example"]\n```\n')
            errors = self._lint({rel: {1: "schemas/realm.schema.json"}}, root)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is not an object", errors[0])

    def test_a_row_naming_a_missing_schema_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rel = self._prose(root, f"# synthetic\n\n{EXAMPLE}")
            errors = self._lint({rel: {1: "schemas/no-such.schema.json"}}, root)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("names a missing schema", errors[0])


# --- Suite section: test_prose_field_table_lint ---
"""Tests for the prose field table gate.

`member_roster_entry` was renamed in the schema while the `client-sync.md` field
table and the schema's own descriptions kept the old row, and nothing compared
the two spellings. These cases pin the three failure shapes the gate has to
catch — a renamed row, a missing row and a permuted order — plus the table
assignment that keeps nested tables in one document from claiming each other.
"""


import sys
import unittest
from pathlib import Path

TEST_PROSE_FIELD_TABLE_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PROSE_FIELD_TABLE_LINT_ROOT))

from tools.artifact_lint.prose import _described_names, field_tables, locate_tables, operation_note_field_drift


def table(*names: str) -> str:
    rows = "\n".join(f"| `{name}` | `Id` | MUST | note |" for name in names)
    return "| field | type | required | note |\n| --- | --- | --- | --- |\n" + rows


class ProseFieldTableLintTest(unittest.TestCase):
    def test_field_table_reads_backticked_first_column(self) -> None:
        found = field_tables(table("actor_id", "membership", "subject_account_id"))
        self.assertEqual(found, [(1, ["actor_id", "membership", "subject_account_id"])])

    def test_table_whose_first_column_is_prose_is_not_a_field_table(self) -> None:
        text = "| field | type |\n| --- | --- |\n| plain text | x |\n| more | y |\n| rows | z |"
        self.assertEqual(field_tables(text), [])

    def test_renamed_row_is_still_matched_to_its_binding(self) -> None:
        text = table("actor_id", "membership", "subject_id", "identity_event_ids")
        declared = ["actor_id", "membership", "subject_account_id", "identity_event_ids"]
        located = locate_tables(text, [declared])
        self.assertIsNotNone(located[0])
        self.assertIn("subject_id", located[0][1])
        self.assertNotEqual(located[0][1], declared)

    def test_exact_tables_are_claimed_before_overlapping_ones(self) -> None:
        text = (
            table("device_id", "display_name", "platform", "push_gateway_url")
            + "\n\n"
            + table("device_id", "platform", "push_gateway_url")
        )
        wide = ["device_id", "display_name", "platform", "push_gateway_url"]
        narrow = ["device_id", "platform", "push_gateway_url"]
        located = locate_tables(text, [wide, narrow])
        self.assertEqual(located[0][1], wide)
        self.assertEqual(located[1][1], narrow)

    def test_permuted_order_is_reported_as_a_different_list(self) -> None:
        declared = ["start", "end", "timezone"]
        located = locate_tables(table("start", "timezone", "end"), [declared])
        self.assertEqual(set(located[0][1]), set(declared))
        self.assertNotEqual(located[0][1], declared)

    def test_unmatched_binding_resolves_to_nothing(self) -> None:
        located = locate_tables(table("alpha_id", "beta_id", "gamma_id"), [["one_id", "two_id"]])
        self.assertIsNone(located[0])

    def test_described_names_reads_the_object_and_its_properties(self) -> None:
        node = {
            "description": "Gates on subject_account_id.",
            "properties": {
                "handle_claims": {"description": "MUST be omitted unless subject_id is disclosed."},
                "subject_account_id": {"type": "object"},
            },
        }
        self.assertEqual(
            _described_names(node), {"subject_account_id", "subject_id"}
        )

    def test_operation_notes_reject_member_from_an_unrelated_schema(self) -> None:
        documents = {
            "operation.schema.json": {
                "$defs": {
                    "request": {"type": "object", "properties": {"request_id": {}}},
                    "response": {"type": "object", "properties": {"status": {}}},
                }
            },
            "other.schema.json": {
                "type": "object",
                "properties": {"retired_member": {}},
            },
        }
        operation = {
            "operation": "ak.test.command.run.v1",
            "request_schema_ref": "schemas/operation.schema.json#/$defs/request",
            "response_schema_ref": "schemas/operation.schema.json#/$defs/response",
            "notes": "The request_id is stable and retired_member is returned.",
        }
        errors = operation_note_field_drift(
            [operation], documents, {"operations": {}}
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("retired_member", errors[0])

    def test_operation_note_cross_object_exemption_is_exact(self) -> None:
        documents = {
            "operation.schema.json": {
                "type": "object",
                "properties": {"request_id": {}},
            },
            "other.schema.json": {
                "type": "object",
                "properties": {"audit_record_id": {}},
            },
        }
        operation = {
            "operation": "ak.test.command.run.v1",
            "request_schema_ref": "schemas/operation.schema.json#",
            "notes": "The audit_record_id names a separately retained audit object.",
        }
        exemptions = {
            "operations": {
                "ak.test.command.run.v1": {
                    "fields": ["audit_record_id"],
                    "rationale": "Operation notes reference the separately retained audit object identifier.",
                }
            }
        }
        self.assertEqual(
            operation_note_field_drift([operation], documents, exemptions), []
        )
        operation["notes"] = "No external field is named."
        errors = operation_note_field_drift([operation], documents, exemptions)
        self.assertEqual(len(errors), 1)
        self.assertIn("make no such cross-object mention", errors[0])
        empty_errors = operation_note_field_drift(
            [operation],
            documents,
            {
                "operations": {
                    "ak.test.command.run.v1": {
                        "fields": [],
                        "rationale": "Empty field lists are forbidden in operation note exemptions.",
                    }
                }
            },
        )
        self.assertTrue(any("non-empty string array" in e for e in empty_errors), empty_errors)


# --- Suite section: test_prose_selector_list_gate ---
"""Mutation tests for the registered-family / normative-list gate.

`zh/sync/current-state.md` section 2 introduces the registered v1 selector kind
list and enumerates every registered family. That is a closure claim an implementer acts on: an unlisted
selector is one it MUST reject. So the list is not documentation of the
registry, it is a second copy of it -- and the copy rotted the first time a
batch added families without touching prose, because nothing connected them.

Each test states one proposition about that connection. The first is the live
assertion; the rest are mutations that must be reported.
"""


import json
import sys
import unittest
from pathlib import Path

TEST_PROSE_SELECTOR_LIST_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_PROSE_SELECTOR_LIST_GATE_ROOT))

from tools.artifact_lint import proof_context_schemas as _selector_list_gate


def errors_for(prose: str | None = None, families: list[str] | None = None) -> list[str]:
    """Run the gate against substituted prose and/or a substituted registry."""
    lint = _selector_list_gate.Lint()
    original_read = Path.read_text
    original_is_file = Path.is_file
    original_families = _selector_list_gate._registered_state_families

    if prose is not None:
        def read_text(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            if self == _selector_list_gate.CURRENT_RESULTS_PROSE:
                return prose
            return original_read(self, *args, **kwargs)

        def is_file(self):  # type: ignore[no-untyped-def]
            if self == _selector_list_gate.CURRENT_RESULTS_PROSE:
                return True
            return original_is_file(self)

        Path.read_text = read_text  # type: ignore[method-assign]
        Path.is_file = is_file  # type: ignore[method-assign]
    if families is not None:
        _selector_list_gate._registered_state_families = lambda _lint: set(families)  # type: ignore[assignment]
    try:
        _selector_list_gate.check_registered_families_are_listed_in_prose(lint)
    finally:
        Path.read_text = original_read  # type: ignore[method-assign]
        Path.is_file = original_is_file  # type: ignore[method-assign]
        _selector_list_gate._registered_state_families = original_families  # type: ignore[assignment]
    return lint.errors


class ProseSelectorListTest(unittest.TestCase):
    def test_the_live_prose_lists_every_registered_family(self) -> None:
        self.assertEqual(errors_for(), [])

    def test_the_live_prose_and_registry_agree_on_the_count(self) -> None:
        """A count check, so a family added to only one side is visible as a number."""
        registry = json.loads(
            (TEST_PROSE_SELECTOR_LIST_GATE_ROOT / "spec/v1/artifacts/registry/contract-registry.json").read_text(
                encoding="utf-8"
            )
        )
        registered = {
            row["state_kind"]
            for row in registry["current_state_registry"]["state_kinds"]
        }
        text = _selector_list_gate.CURRENT_RESULTS_PROSE.read_text(encoding="utf-8")
        section = text.split(_selector_list_gate.CURRENT_RESULTS_PROSE_HEADING)[1].split("\n## ")[0]
        listed = set(_selector_list_gate._PROSE_FAMILY_TOKEN_RE.findall(section))
        self.assertEqual(sorted(registered - listed), [])

    def test_a_registered_family_missing_from_the_list_is_reported(self) -> None:
        """This is the exact regression the gate exists for: the registry grew,
        the list did not."""
        reported = errors_for(families=["realm_profile", "a_family_prose_never_names"])
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("a_family_prose_never_names", reported[0])

    def test_several_omissions_are_reported_together(self) -> None:
        reported = errors_for(families=["first_missing_family", "second_missing_family"])
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("first_missing_family", reported[0])
        self.assertIn("second_missing_family", reported[0])

    def test_a_name_listed_outside_the_section_does_not_count(self) -> None:
        """Section 2 is the closure claim; a mention elsewhere in the file is not
        the list an implementer reads as closed."""
        prose = (
            "# current results\n\n`lonely_family` appears here.\n\n"
            + _selector_list_gate.CURRENT_RESULTS_PROSE_HEADING
            + "\n\n- nothing registered is named here;\n\n## 3. 其它\n\n`lonely_family` again.\n"
        )
        reported = errors_for(prose=prose, families=["lonely_family"])
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("lonely_family", reported[0])

    def test_a_name_inside_the_section_counts(self) -> None:
        prose = (
            _selector_list_gate.CURRENT_RESULTS_PROSE_HEADING
            + "\n\n- `listed_family`：something;\n\n## 3. 其它\n"
        )
        self.assertEqual(errors_for(prose=prose, families=["listed_family"]), [])

    def test_renaming_the_anchor_heading_is_reported(self) -> None:
        """Without this the gate would go quiet instead of red, which is the
        failure mode it was written against."""
        prose = "## 2. 别的标题\n\n- `listed_family`：something;\n"
        reported = errors_for(prose=prose, families=["listed_family"])
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("heading to anchor", reported[0])

    def test_a_duplicated_anchor_heading_is_reported(self) -> None:
        prose = (
            _selector_list_gate.CURRENT_RESULTS_PROSE_HEADING
            + "\n\n- `listed_family`：a;\n\n"
            + _selector_list_gate.CURRENT_RESULTS_PROSE_HEADING
            + "\n\n- `listed_family`：b;\n"
        )
        reported = errors_for(prose=prose, families=["listed_family"])
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("heading to anchor", reported[0])

    def test_an_unbackticked_family_name_does_not_count_as_listed(self) -> None:
        """The list is machine-readable only because every family is code-spanned;
        a plain-text mention is not a registered spelling."""
        prose = (
            _selector_list_gate.CURRENT_RESULTS_PROSE_HEADING
            + "\n\n- listed_family：mentioned without backticks;\n"
        )
        reported = errors_for(prose=prose, families=["listed_family"])
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("listed_family", reported[0])


# --- Suite section: test_reason_code_producer_lint ---
"""Check active and reserved error and reason code producer contracts."""


import json
import sys
import tempfile
import unittest
from pathlib import Path

TEST_REASON_CODE_PRODUCER_LINT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_REASON_CODE_PRODUCER_LINT_ROOT))

from tools.artifact_lint.core import Lint
from tools.artifact_lint.reason_code_producers import check_reason_code_producer_paths


def active(code: str) -> dict:
    return {"code": code, "status": "active"}


def reserved(code: str) -> dict:
    return {
        "code": code,
        "status": "reserved",
        "applies_to": ["test_surface"],
        "activation_condition": "Add a canonical machine producer in the same release.",
    }


def registry_with(*rows: dict) -> dict:
    return {"codes": [], "reason_codes": list(rows)}


def run(
    registry: dict,
    artifacts: dict[str, str] | None = None,
) -> list[str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        art = root / "artifacts"
        (art / "registry").mkdir(parents=True)
        (art / "registry" / "error-code-registry.json").write_text(
            json.dumps(registry), encoding="utf-8"
        )
        for name, text in (artifacts or {}).items():
            path = art / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        lint = Lint()
        check_reason_code_producer_paths(lint, artifacts_root=art)
        return [str(error) for error in lint.errors]


REFERENCING_SCHEMA = {
    "schemas/example.schema.json": json.dumps(
        {"description": "reducer rejects with reason_code=bound_code when the cell is bottom"}
    )
}


class ReasonCodeProducerLintTest(unittest.TestCase):
    def test_runner_registers_the_shared_error_code_producer_gate(self) -> None:
        source = (TEST_REASON_CODE_PRODUCER_LINT_ROOT / "tools/artifact_lint/runner.py").read_text(encoding="utf-8")
        self.assertIn("check_reason_code_producer_paths(lint)", source)

    def test_cross_repo_reason_code_use_excludes_generated_declarations(self):
        from tools.artifact_lint.reason_code_producers import implementation_references
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "arkret"
            for name, content in (
                ("arkret/tools/checks/event.py", 'reject("scope_ref_mismatch")'),
                ("arkret-rust-sdk/crates/a/src/generated/decl.rs", 'ReasonCode::UNUSED'),
                ("coland/crates/domain/src/call.rs", 'arkret_wire::ReasonCode::RECORDING_STATE_TRANSITION_INVALID'),
            ):
                path = root.parent / name
                path.parent.mkdir(parents=True)
                path.write_text(content, encoding="utf-8")
            live = {"recording_state_transition_invalid", "scope_ref_mismatch"}
            self.assertEqual(implementation_references(root, live | {"unused"}), live)
            call = root.parent / "coland/crates/domain/src/call.rs"
            call.write_text("ReasonCode  ::\n OTHER", encoding="utf-8")
            self.assertEqual(
                implementation_references(root, live | {"unused", "other"}),
                {"scope_ref_mismatch", "other"},
            )

    def test_referenced_code_passes(self) -> None:
        errors = run(registry_with(active("bound_code")), REFERENCING_SCHEMA)
        self.assertEqual(errors, [])

    def test_active_unreferenced_code_fails(self) -> None:
        errors = run(
            registry_with(active("bound_code"), active("orphan_code")),
            REFERENCING_SCHEMA,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("orphan_code) is active but has no machine producer path", errors[0])

    def test_reserved_unreferenced_code_passes(self) -> None:
        errors = run(
            registry_with(active("bound_code"), reserved("orphan_code")),
            REFERENCING_SCHEMA,
        )
        self.assertEqual(errors, [])

    def test_reserved_code_must_not_be_emitted(self) -> None:
        errors = run(
            registry_with(reserved("bound_code")), REFERENCING_SCHEMA
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("reserved but a machine artifact emits/references it", errors[0])

    def test_reserved_code_requires_applies_to_and_activation_condition(self) -> None:
        errors = run(
            registry_with({"code": "orphan_code", "status": "reserved"}),
        )
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("requires a non-empty unique applies_to" in error for error in errors))
        self.assertTrue(any("requires activation_condition" in error for error in errors))

    def test_unknown_status_is_rejected(self) -> None:
        errors = run(
            registry_with({"code": "orphan_code", "status": "planned"}),
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("status must be one of", errors[0])

    def test_substring_match_is_not_a_reference(self) -> None:
        artifacts = {
            "schemas/example.schema.json": json.dumps({"description": "see orphan_code_v2 and xorphan_code"})
        }
        errors = run(registry_with(active("orphan_code")), artifacts)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("orphan_code) is active but has no machine producer path", errors[0])

    def test_generated_report_does_not_count_as_producer(self) -> None:
        artifacts = {"reports/some-report.json": json.dumps({"codes": ["orphan_code"]})}
        errors = run(registry_with(active("orphan_code")), artifacts)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("orphan_code) is active but has no machine producer path", errors[0])

    def test_current_registry_matches_producers(self) -> None:
        lint = Lint()
        check_reason_code_producer_paths(lint)
        self.assertEqual(lint.errors, [])


# --- Suite section: test_section_identity_gate ---
"""Mutation tests for the section-identity gate.

Check ambiguous section numbers and unresolved fragments against the current prose.
"""


import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_SECTION_IDENTITY_GATE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TEST_SECTION_IDENTITY_GATE_ROOT))

from tools.artifact_lint import core
from tools.artifact_lint import prose as gate
from tools.artifact_lint.core import Lint

NEWLINE = chr(10)


GREEN_PAGE = """# 探针页

## 1. 第一节

正文一。见 [§2 第二节](#2-第二节)。

## 2. 第二节

正文二。见 [另一页 §1](./other.md#1-另一节)。

### 2.1 指向节

> **引用别名（normative pointer）**：本节不独立新增义务，其全部规范内容见
> [§1 第一节](#1-第一节)。
"""

OTHER_PAGE = """# 另一页

## 1. 另一节

正文。
"""

ARTIFACT = {
    "rows": [{"source_anchor": "spec/v1/zh/probe.md#1-第一节"}],
}


class SectionIdentityGateTest(unittest.TestCase):
    """Each test mutates one thing and asserts the gate notices."""

    def run_gates(
        self,
        *,
        pages: dict[str, str] | None = None,
        artifacts: dict[str, dict] | None = None,
        which: str = "all",
    ) -> list[str]:
        pages = {"probe.md": GREEN_PAGE, "other.md": OTHER_PAGE} if pages is None else pages
        artifacts = {"registry/probe.json": ARTIFACT} if artifacts is None else artifacts

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            zh = root / "spec" / "v1" / "zh"
            zh.mkdir(parents=True)
            page_paths = []
            for name, text in pages.items():
                path = zh / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
                page_paths.append(path)
            artifacts_root = root / "spec" / "v1" / "artifacts"
            artifacts_root.mkdir(parents=True)
            for name, document in artifacts.items():
                path = artifacts_root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
            lint = Lint()
            with mock.patch.object(gate, "ROOT", root), mock.patch.object(
                gate, "SPEC_ROOT", root / "spec" / "v1"
            ), mock.patch.object(gate, "ARTIFACTS", artifacts_root), mock.patch.object(
                gate, "markdown_files", lambda: page_paths
            ), mock.patch.object(
                core, "ROOT", root
            ), mock.patch.dict(Lint.rel.__globals__, {"ROOT": root}):
                if which in ("all", "numbers"):
                    gate.check_numbered_heading_identity(lint)
                if which in ("all", "links"):
                    gate.check_markdown_fragment_targets(lint)
                if which in ("all", "linked_sections"):
                    gate.check_linked_page_section_refs(lint)
                if which in ("all", "artifacts"):
                    gate.check_artifact_fragment_targets(lint)
                if which in ("all", "pointers"):
                    gate.check_normative_pointer_aliases(lint)
            return lint.errors

    # ---- baselines -------------------------------------------------------

    def test_the_probe_tree_is_green(self) -> None:
        """Without a mutation nothing fires, so every red below is the mutation."""
        self.assertEqual([], self.run_gates())

    def test_the_committed_spec_is_green(self) -> None:
        """The real tree passes, so no rule has quietly stopped matching prose."""
        lint = Lint()
        gate.check_numbered_heading_identity(lint)
        gate.check_markdown_fragment_targets(lint)
        gate.check_linked_page_section_refs(lint)
        gate.check_artifact_fragment_targets(lint)
        gate.check_normative_pointer_aliases(lint)
        self.assertEqual([], lint.errors)

    # ---- linked page section refs ---------------------------------------

    def test_a_linked_page_citation_of_a_missing_section_turns_the_gate_red(self) -> None:
        """The plain-text gate strips the link, taking the page name with it."""
        page = GREEN_PAGE + "\n见 [`other.md`](./other.md) §9.7 的规则。\n"
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="linked_sections"
        )
        self.assertTrue(
            any("does not have" in error for error in errors), errors
        )

    def test_a_linked_page_citation_of_a_real_section_stays_green(self) -> None:
        page = GREEN_PAGE + "\n见 [`other.md`](./other.md) §1 的规则。\n"
        self.assertEqual(
            [],
            self.run_gates(
                pages={"probe.md": page, "other.md": OTHER_PAGE},
                which="linked_sections",
            ),
        )

    def test_a_section_number_inside_the_link_label_is_resolved(self) -> None:
        """``[`other.md` §9.7](./other.md)`` is the shape 842 citations use."""
        page = GREEN_PAGE + NEWLINE + "见 [`other.md` §9.7](./other.md) 的规则。" + NEWLINE
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="linked_sections"
        )
        self.assertTrue(any("does not have" in error for error in errors), errors)

    def test_a_real_section_inside_the_link_label_stays_green(self) -> None:
        page = GREEN_PAGE + NEWLINE + "见 [`other.md` §1](./other.md) 的规则。" + NEWLINE
        self.assertEqual(
            [],
            self.run_gates(
                pages={"probe.md": page, "other.md": OTHER_PAGE},
                which="linked_sections",
            ),
        )

    # ---- numbered heading identity --------------------------------------

    def test_a_number_naming_two_sections_turns_the_gate_red(self) -> None:
        page = GREEN_PAGE + "\n## 2. 冒名顶替的第二节\n\n正文。\n"
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="numbers"
        )
        self.assertTrue(
            any("names two sections" in error for error in errors), errors
        )

    def test_two_headings_producing_one_slug_turn_the_gate_red(self) -> None:
        """Renderers resolve the first, so the second is unaddressable."""
        page = GREEN_PAGE + "\n### 2.1 指向节\n\n正文。\n"
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="numbers"
        )
        self.assertTrue(
            any("is produced by two headings" in error for error in errors), errors
        )

    def test_a_duplicate_number_inside_a_code_fence_is_not_a_heading(self) -> None:
        """A sample document in a fence is an example, not a section of this page."""
        page = GREEN_PAGE + "\n```markdown\n## 2. 示例里的第二节\n```\n"
        self.assertEqual(
            [],
            self.run_gates(
                pages={"probe.md": page, "other.md": OTHER_PAGE}, which="numbers"
            ),
        )

    # ---- markdown fragments ---------------------------------------------

    def test_a_link_to_a_heading_that_does_not_exist_turns_the_gate_red(self) -> None:
        page = GREEN_PAGE.replace("#1-第一节", "#1-不存在的节")
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="links"
        )
        self.assertTrue(
            any("has no such heading" in error for error in errors), errors
        )

    def test_a_cross_page_link_resolves_against_the_other_page(self) -> None:
        page = GREEN_PAGE.replace("./other.md#1-另一节", "./other.md#1-并不在另一页")
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="links"
        )
        self.assertTrue(
            any("other.md" in error and "has no such heading" in error for error in errors),
            errors,
        )

    def test_an_external_url_fragment_is_not_a_section_reference(self) -> None:
        page = GREEN_PAGE + "\n见 [RFC 9530 §2](https://example.test/rfc#section-2)。\n"
        self.assertEqual(
            [],
            self.run_gates(
                pages={"probe.md": page, "other.md": OTHER_PAGE}, which="links"
            ),
        )

    # ---- artifact anchors ------------------------------------------------

    def test_an_artifact_anchor_with_no_such_heading_turns_the_gate_red(self) -> None:
        artifact = {"rows": [{"source_anchor": "spec/v1/zh/probe.md#1-并不存在"}]}
        errors = self.run_gates(
            artifacts={"registry/probe.json": artifact}, which="artifacts"
        )
        self.assertTrue(
            any("artifact anchor" in error for error in errors), errors
        )

    def test_a_bare_number_anchor_turns_the_gate_red(self) -> None:
        """`...md#2.1` names a section number, which no renderer resolves."""
        artifact = {"rows": [{"normative": "zh/probe.md#2.1"}]}
        errors = self.run_gates(
            artifacts={"registry/probe.json": artifact}, which="artifacts"
        )
        self.assertTrue(
            any("retired section-number form" in error for error in errors), errors
        )

    def test_a_bare_number_anchor_is_red_even_when_the_number_exists(self) -> None:
        """The number resolving is not the point: the fragment still cannot be clicked."""
        artifact = {"rows": [{"normative": "zh/probe.md#1"}]}
        errors = self.run_gates(
            artifacts={"registry/probe.json": artifact}, which="artifacts"
        )
        self.assertTrue(
            any("retired section-number form" in error for error in errors), errors
        )

    def test_an_explicit_html_anchor_resolves(self) -> None:
        """A table row cannot be an ATX heading, so it carries `<a id>` instead."""
        page = GREEN_PAGE + NEWLINE + '| <a id="probe-001"></a>1 | 条款 |' + NEWLINE
        artifact = {"rows": [{"source_anchor": "spec/v1/zh/probe.md#probe-001"}]}
        self.assertEqual(
            [],
            self.run_gates(
                pages={"probe.md": page},
                artifacts={"registry/probe.json": artifact},
                which="artifacts",
            ),
        )

    def test_an_html_anchor_inside_a_code_fence_does_not_resolve(self) -> None:
        """A sample in a fence is not a target, exactly as a fenced heading is not."""
        page = (
            GREEN_PAGE
            + NEWLINE
            + "```html"
            + NEWLINE
            + '<a id="probe-002"></a>'
            + NEWLINE
            + "```"
            + NEWLINE
        )
        artifact = {"rows": [{"source_anchor": "spec/v1/zh/probe.md#probe-002"}]}
        errors = self.run_gates(
            pages={"probe.md": page},
            artifacts={"registry/probe.json": artifact},
            which="artifacts",
        )
        self.assertTrue(any("artifact anchor" in error for error in errors), errors)

    # ---- normative pointers ---------------------------------------------

    def test_a_pointer_that_also_carries_prose_turns_the_gate_red(self) -> None:
        """Half the obligation here and half there means neither copy is authoritative."""
        page = GREEN_PAGE + "\n带 body 的请求 MUST 绑定 Content-Digest。\n"
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="pointers"
        )
        self.assertTrue(
            any("outside the pointer block" in error for error in errors), errors
        )

    def test_a_pointer_with_two_targets_turns_the_gate_red(self) -> None:
        page = GREEN_PAGE.replace(
            "> [§1 第一节](#1-第一节)。",
            "> [§1 第一节](#1-第一节) 与 [§2 第二节](#2-第二节)。",
        )
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="pointers"
        )
        self.assertTrue(
            any("with 2 link targets" in error for error in errors), errors
        )

    def test_a_pointer_with_no_target_turns_the_gate_red(self) -> None:
        page = GREEN_PAGE.replace("> [§1 第一节](#1-第一节)。", "> 见本页上文。")
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="pointers"
        )
        self.assertTrue(
            any("with 0 link targets" in error for error in errors), errors
        )

    def test_a_pointer_without_a_fragment_turns_the_gate_red(self) -> None:
        """Naming a page is not naming the section that carries the obligation."""
        page = GREEN_PAGE.replace("(#1-第一节)", "(./other.md)")
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="pointers"
        )
        self.assertTrue(
            any("without a section fragment" in error for error in errors), errors
        )

    def test_a_pointer_at_a_missing_section_turns_the_gate_red(self) -> None:
        page = GREEN_PAGE.replace("(#1-第一节)", "(#1-并不存在)")
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="pointers"
        )
        self.assertTrue(
            any("has no such heading" in error for error in errors), errors
        )

    def test_a_pointer_chain_turns_the_gate_red(self) -> None:
        """A pointer that points at a pointer has no authoritative end."""
        page = GREEN_PAGE.replace(
            "## 1. 第一节\n\n正文一。见 [§2 第二节](#2-第二节)。",
            "## 1. 第一节\n\n> **引用别名（normative pointer）**：其全部规范内容见\n"
            "> [另一页 §1](./other.md#1-另一节)。",
        ).replace("(#1-第一节)", "(#1-第一节)")
        errors = self.run_gates(
            pages={"probe.md": page, "other.md": OTHER_PAGE}, which="pointers"
        )
        self.assertTrue(
            any("itself a pointer" in error for error in errors), errors
        )

    def test_the_parent_of_a_pointer_section_is_not_itself_a_pointer(self) -> None:
        """A pointer block belongs to the section declaring it, not to its ancestors."""
        self.assertEqual([], self.run_gates(which="pointers"))


if __name__ == "__main__":
    unittest.main()
