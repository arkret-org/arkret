"""FSM-3. Interpret the ordered comparisons in the canonical replica table."""
from itertools import permutations
from operator import eq, ge, gt, lt, ne
import re
from typing import NamedTuple

from . import artifact, explore


class Record(NamedTuple):
    status_sequence: int
    binding_revision: int
    account_status_record_id: str
    previous_account_status_record_id: str


TABLE = artifact("registry/account-status-replica-decision-table.json")["classifications"]
COMPARE = {"==": eq, "!=": ne, ">=": ge, ">": gt, "<": lt}


def matches(term, submitted, head):
    field, op, value, plus = re.fullmatch(
        r"submitted\.(\w+) (==|!=|>=|>|<) (1|head\.\w+)( \+ 1)?", term
    ).groups()
    right = 1 if value == "1" else getattr(head, value[5:])
    return COMPARE[op](getattr(submitted, field), right + 1 if plus else right)


def receive(head, record, table=TABLE):
    for row in table:
        if row["head_state"] != ("absent" if head is None else "present"):
            continue
        if all(matches(term, record, head) for term in row["condition"].split(" && ")):
            return row, record if row["replica_writes"] == "advance" else head
    raise AssertionError((head, record))


def safety(table=TABLE):
    # Distinct ids for every predecessor and version, including both fork arms.
    records = []
    predecessors = [""]
    for seq in range(1, 4):
        layer = [Record(seq, version, f"{prev}/{version}{arm}", prev)
                 for prev in predecessors for version in (1, 2) for arm in "AB"]
        records.extend(layer)
        predecessors = [r.account_status_record_id for r in layer]
    seen = set()

    def edges(head):
        for candidate in records:
            row, after = receive(head, candidate, table)
            seen.add(row["name"])
            yield (candidate, row["name"], row["outcome"], row["retryable_for_exact_record"],
                   row["replica_writes"]), after

    def check(head, action, after):
        record, name, outcome, retryable, writes = action
        gap = record.status_sequence - (head.status_sequence if head else 0)
        if gap < 0:
            expected = "rejected"
            assert name == "stale"
        elif head and record.binding_revision < head.binding_revision:
            expected = "rejected"
            assert name == "binding_revision_rollback"
        elif gap > 1:
            expected = "dependency_missing"
        elif record == head:
            expected = "duplicate"
        elif gap == 1 and (not head or record.previous_account_status_record_id == head.account_status_record_id):
            expected = "accepted"
        else:
            expected = "rejected"
        assert outcome == expected
        assert retryable == (expected == "dependency_missing")
        assert writes == ("advance" if expected == "accepted" else "none")
        assert after == (record if expected == "accepted" else head)

    result = explore(None, edges, check)
    assert seen == {row["name"] for row in table}
    return result


def liveness():
    # Fair rounds, one nonforking source, no permanent transport loss.
    chain = tuple(Record(i, i, str(i), str(i - 1) if i > 1 else "") for i in range(1, 6))
    for order in permutations(chain):
        head = None
        for _ in chain:
            before = head
            for record in order:
                _, head = receive(head, record)
            if head == chain[-1]:
                break
            assert head != before
        assert head == chain[-1]
