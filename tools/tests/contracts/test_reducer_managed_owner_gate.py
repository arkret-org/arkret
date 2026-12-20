"""A reducer-managed path's owner must name a write authority that exists.

`reducer-managed-path-registry.json` bans a patch path because some other
authority owns the write. `_check_owner` validates that authority: an
`event_kind` owner must be an active Event kind, and a `state_family` owner must
be a family `current-state-registry.json` registers.

"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from tools.artifact_lint import redactable_fields as gate

REGISTRY = gate.REDUCER_MANAGED_REGISTRY_PATH
FAMILIES = gate.CURRENT_RESULT_REGISTRY_PATH
def object_of(registry: dict, kind: str) -> dict:
    for row in registry["objects"]:
        if row["object_kind"] == kind:
            return row
    raise AssertionError(f"{kind} is not a classified object kind")


def path_row(registry: dict, kind: str, path: str) -> dict:
    for row in object_of(registry, kind)["forbidden_patch_paths"]:
        if row["path"] == path:
            return row
    raise AssertionError(f"{kind} does not forbid {path}")


class ReducerManagedOwnerGateTest(unittest.TestCase):
    def _run(self, mutations: dict | None = None) -> list[str]:
        original_load_json = gate.load_json
        documents = {}
        for path, mutate in (mutations or {}).items():
            document = copy.deepcopy(original_load_json(gate.Lint(), path))
            mutate(document)
            documents[path.resolve()] = document

        def load_json_with_mutation(lint, path):
            return documents.get(path.resolve(), original_load_json(lint, path))

        gate.load_json = load_json_with_mutation
        try:
            lint = gate.Lint()
            gate.check_reducer_managed_path_registry(lint)
            return lint.errors
        finally:
            gate.load_json = original_load_json

    def _newly_reported(self, mutations: dict) -> list[str]:
        baseline = set(self._run())
        return sorted(set(self._run(mutations)) - baseline)

    # ---- the live baseline ----------------------------------------------

    def test_the_live_registries_are_clean(self) -> None:
        """Absolute on purpose: a gate whose baseline is not zero cannot say
        whether the next edit broke something."""
        self.assertEqual(self._run(), [])

    # ---- the gate cannot be silenced by an empty family set --------------

    def test_an_empty_family_registry_is_a_failure_not_a_pass(self) -> None:
        """Exactly what the clean break did: the families were still there,
        under a name this reader no longer walked, and an empty set read as
        'every owner is fine'."""

        def mutate(families: dict) -> None:
            families["current_state_registry"]["state_kinds"] = []

        reported = self._newly_reported({FAMILIES: mutate})
        self.assertTrue(
            any("its silence would mean nothing" in error for error in reported),
            reported,
        )

    def test_an_unregistered_state_owner_is_reported(self) -> None:

        def mutate(registry: dict) -> None:
            path_row(registry, "space", "parent_space_id")["owner"] = "space_parent_successor"

        reported = self._newly_reported({REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn(
            "current-state-registry.json does not register: 'space_parent_successor'",
            reported[0],
        )

    # ---- the half of the guard that was already live ---------------------

    def test_an_unknown_event_kind_owner_is_still_reported(self) -> None:
        """`_check_owner`'s other branch never died. It is pinned here so the
        repair to its neighbour cannot quietly take it along."""

        def mutate(registry: dict) -> None:
            row = path_row(registry, "space", "parent_space_id")
            row["owner_kind"] = "event_kind"
            row["owner"] = "ak.space.invent"

        reported = self._newly_reported({REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unknown or inactive event kind: 'ak.space.invent'", reported[0])

    def test_an_unregistered_derived_member_owner_on_non_object_result_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["non_object_results"]:
                if row["state_family"] == "realm_authority_root":
                    row["forbidden_patch_paths"][0]["owner"] = "invented_counter_successor"
                    return
            raise AssertionError("missing realm_authority_root row")

        reported = self._newly_reported({REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("unregistered derived_member rule: 'invented_counter_successor'", reported[0])

    def test_free_prose_reducer_owner_on_universal_path_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            registry["universal_forbidden_patch_paths"][0]["owner"] = (
                "The create Event's own event_id, retyped."
            )

        reported = self._newly_reported({REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("must name a registered closed reducer rule", reported[0])

    def test_undeclared_property_on_non_object_result_is_reported(self) -> None:
        def mutate(registry: dict) -> None:
            for row in registry["non_object_results"]:
                if row["state_family"] == "realm_authority_root":
                    row["forbidden_patch_paths"][0]["path"] = "invented_member"
                    return
            raise AssertionError("missing realm_authority_root row")

        reported = self._newly_reported({REGISTRY: mutate})
        self.assertEqual(len(reported), 1, reported)
        self.assertIn("is not a declared property of this object schema", reported[0])


if __name__ == "__main__":
    unittest.main()
