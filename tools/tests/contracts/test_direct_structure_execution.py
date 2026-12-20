"""Publish only observed JSON Schema outcomes for the direct structure suite."""
import json
import sys
import unittest

from tools.artifact_lint.direct_conversation_structure import Lint, check_direct_conversation_structure


def results():
    lint = Lint()
    observed = []
    check_direct_conversation_structure(lint, observed)
    if lint.errors:
        raise ValueError(lint.errors)
    return observed


class DirectStructureTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 37)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
