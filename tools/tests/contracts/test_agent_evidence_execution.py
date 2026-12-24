"""Exercise signed Agent evidence without assuming publication order."""
import json
import sys
import unittest

from tools.artifact_lint.agent_runtime_contract import Lint, check_agent_authority_evidence_fixture


def results():
    lint = Lint()
    executed = []
    check_agent_authority_evidence_fixture(lint, executed)
    if lint.errors:
        raise ValueError(lint.errors)
    return executed


class AgentEvidenceTests(unittest.TestCase):
    def test_all(self):
        observations = results()
        self.assertEqual(len(observations), 24)
        self.assertEqual(len({row["case_id"] for row in observations}), len(observations))


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
