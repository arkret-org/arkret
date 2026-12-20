"""Replay the declared revoke ledger, including exact conflict and restart paths."""
import json
import sys
import unittest

from tools.artifact_lint.fixtures import ARTIFACTS, Lint, check_applet_revoke_saga_contract


def replay(case, steps):
    accepted = []
    persisted = False
    fenced = False
    binding = case["request_binding"]
    if not binding:
        raise ValueError("empty request binding")

    def run(actions):
        nonlocal persisted, fenced
        rejected = False
        for action in actions:
            if action == "persist_ledger" and not persisted:
                persisted = True
            elif action == "load_ledger" and persisted:
                if case.get("restart_request_binding", binding) != binding:
                    raise ValueError("changed restart binding")
            elif action == "fence_applet_writes" and accepted == steps[:1] and not fenced:
                fenced = True
            elif action.startswith("observe_terminal:") and action.split(":", 1)[1] in accepted:
                continue
            elif action in ("persist_outcome", "crash") and persisted and (not accepted or fenced):
                if action != actions[-1]:
                    raise ValueError("actions after stop")
                return "complete" if accepted == steps else "partially_completed"
            else:
                kind, _, step = action.partition(":")
                if not persisted or rejected or (accepted and not fenced) or steps[len(accepted):][:1] != [step]:
                    raise ValueError(f"out-of-order effect {action}")
                if kind == "accepted":
                    accepted.append(step)
                elif kind == "rejected":
                    rejected = True
                else:
                    raise ValueError(f"invalid action {action}")
        raise ValueError("missing terminal action")

    actions = case.get("timeline")
    if actions == ["load_ledger", "duplicate_conflict"]:
        replays = case.get("replay_request_bindings", [case.get("replay_request_binding")])
        if not replays or any(not item or item == binding or item.split("/")[-2] != binding.split("/")[-2]
                              for item in replays):
            raise ValueError("not a conflicting request")
        status = "duplicate_conflict"
    elif actions == ["reject_plan_or_submission_mismatch"]:
        status = "param_invalid"
    elif actions == ["reject_stale_recomputed_plan"]:
        status = "failed_precondition"
    elif actions is None:
        first = run(case["first_attempt"])
        if case.get("expected_first_status", first) != first:
            raise ValueError("incorrect first outcome")
        status = run(case["restart_timeline"])
    else:
        status = run(actions)
    observations = {"expected_status": status, "expected_new_effect_count": len(accepted),
                    "expected_new_domain_effect_count": len(accepted),
                    "expected_pending_steps": steps[len(accepted) + 1:]}
    for key, value in observations.items():
        if (key == "expected_status" or key in case) and case.get(key) != value:
            raise ValueError(f"{case['case_id']}: {key} expected {case.get(key)}, observed {value}")
    return sum(key in case for key in observations)


def results():
    lint = Lint()
    check_applet_revoke_saga_contract(lint)
    if lint.errors:
        raise ValueError(lint.errors)
    fixture = json.loads((ARTIFACTS / "fixtures/applet-revoke-saga-fixture.json").read_bytes())
    steps = [step["step_id"] for step in fixture["plan"]["steps"]]
    return [{"case_id": case["case_id"], "assertions": replay(case, steps)} for case in fixture["cases"]]


class RevokeTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 9)

    def test_restart_cannot_repeat_effect(self):
        with self.assertRaises(ValueError):
            replay({"request_binding": "key/body",
                    "first_attempt": ["persist_ledger", "accepted:a", "fence_applet_writes", "crash"],
                    "restart_timeline": ["load_ledger", "accepted:a", "persist_outcome"]}, ["a", "b"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
