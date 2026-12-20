"""Observe direct Signal admission at the independent authority boundaries."""
import json
import sys
import unittest

from tools.artifact_lint.direct_conversation_admission import (
    Lint, SIGNAL_FIXTURE, check_direct_conversation_signal_admission,
)


def observe(case, products):
    if "outer_participant_valid" in case:
        if case["product_action"] not in products:
            raise ValueError("unknown encrypted product")
        if case["outer_participant_valid"] and case["outer_class"] == "session":
            return {"expected": "eligible_for_recipient_decryption"}
        return {"expected_self_problem": "signal_class_denied", "expected_peer": "opaque_per_item_drop",
                "expected_delivery": "no_authenticated_data_frame"}
    if "stage" in case:
        stage = case["stage"]
        if stage == "source_outbound_recheck":
            return {"expected": "send_or_drop", "send": case["sender_active"]}
        if stage == "destination_peer_ingress":
            return {"expected": "opaque_per_item_relay_or_drop", "relay": case["projection_current"]}
        if stage == "recipient_delivery":
            return {"expected": "authenticated_frame_or_no_frame", "deliver": case["sender_active"]}
        raise ValueError(stage)
    if "governance_writer" in case:
        if case["governance_writer"] != "current_governance_station_only":
            raise ValueError("unexpected second writer")
        return {"consumer_writes_membership_or_capability": False, "consumer_signs_stream_commit": False}
    if case["same_outer_envelope_for_all_product_actions"]:
        return {"station_may_infer_product_action": False, "expected": "recipient_only_product_policy"}
    raise ValueError("distinguishable ciphertext")


def results():
    lint = Lint()
    check_direct_conversation_signal_admission(lint)
    if lint.errors:
        raise ValueError(lint.errors)
    doc = json.loads(SIGNAL_FIXTURE.read_bytes())
    rows = []
    for case in doc["cases"]:
        actual = observe(case, doc["encrypted_product_actions"])
        for key, value in actual.items():
            if case[key] != value:
                raise ValueError(f"{case['case_id']}: {key}")
        rows.append({"case_id": case["case_id"], "assertions": len(actual)})
    return rows


class DirectSignalTests(unittest.TestCase):
    def test_all(self):
        self.assertEqual(len(results()), 12)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
