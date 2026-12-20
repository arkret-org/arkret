"""Reference decisions at the describe, orphan GC and upload boundaries."""
import json
import sys
import unittest

from tools.artifact_lint.core import ARTIFACTS, schema_validator


def results():
    limits = schema_validator(ARTIFACTS / "schemas/service-describe.schema.json", "#/properties/limits")
    doc = json.loads((ARTIFACTS / "fixtures/blob-ttl-quota-fixture.json").read_bytes())
    rows = []
    for case in doc["cases"]:
        if "limits" in case:
            limits.validate(dict(case["limits"], unreferenced_blob_ttl_ms=3600000))
            actual = {"schema_valid": limits.is_valid(case["limits"])}
        elif "outbound_queue_state" in case:
            locked = case["outbound_queue_state"] == "queued"
            expired = case["elapsed_ms"] >= case["unreferenced_blob_ttl_ms"]
            actual = {"orphan_gc_eligible": expired and not locked,
                      "lock": "pending_outbound_reference" if locked else None}
        elif case["operation_id"] == "ak.self.blob.command.upload.v1":
            over = case["upload_length"] > case["remaining_quota_bytes"]
            actual = {"decision": "reject" if over else "accept",
                      "error_code": "blob_quota_exceeded" if over else None, "patch_chunks_sent": 0}
        else:
            raise ValueError("unknown upload operation")
        if actual != case["expected"]:
            raise ValueError(f"{case['case_id']}: {actual}")
        rows.append({"case_id": case["case_id"], "assertions": 1})
    return rows


class QuotaTests(unittest.TestCase):
    def test_quota(self):
        self.assertEqual(len(results()), 3)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        print(json.dumps(results()))
    else:
        unittest.main()
