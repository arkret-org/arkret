"""Small finite safety models for transitions requiring a single authority."""
import json
from itertools import product

from . import artifact, explore


def recovery(quorum):
    states = artifact("schemas/recovery-session.schema.json")["$defs"]["session_state"]["enum"]

    def edges(s):
        generation, phase, votes = s
        yield "restart", s
        yield "old proof", s
        if phase == "pending":
            for voter in (1, 2):
                new = votes | voter
                if new.bit_count() < quorum:
                    yield voter, (generation, "pending", new)
                else:
                    yield voter, (generation, "verified", new)
            yield "expire", (generation, "expired", votes)
        if phase == "verified":
            yield "reanchor", (generation + 1, "completed", votes)
        if phase in ("expired", "completed") and generation < 2:
            yield "new challenge", (generation, "pending", 0)

    def check(s, action, t):
        assert t[1] in states
        assert s[0] <= t[0] <= s[0] + 1
        if t[0] > s[0]:
            assert t[1] == "completed" and t[2].bit_count() >= quorum
        if action == "old proof" or action == "restart":
            assert t == s
        if isinstance(action, int) and s[2] & action:
            assert t == s

    return explore((0, "pending", 0), edges, check)


def handoff():
    required = artifact("schemas/realm-authority-handoff.schema.json")["required"]
    assert {"old_authority_signature", "new_authority_acceptance_signature",
            "final_stream_heads_digest", "from_generation", "to_generation"} <= set(required)

    def edges(s):
        generation, active, imported, head = s
        for sender in range(3):
            allowed = active and sender == generation and head < 2
            yield ("write", sender), (generation, active, imported, head + int(allowed))
        if generation < 2:
            if active:
                yield "freeze", (generation, False, False, head)
            else:
                yield "import corrupt", s
                yield "import verified", (generation, False, True, head)
                if imported:
                    yield "accept", (generation + 1, True, False, head)
        yield "restart", s

    def check(s, action, t):
        if t[0] != s[0]:
            assert t[0] == s[0] + 1 and not s[1] and s[2] and t[1]
        if t[3] != s[3]:
            assert s[1] and action == ("write", s[0]) and s[3] + 1 == t[3]
        if action == "import corrupt":
            assert t == s

    return explore((0, True, False, 0), edges, check)


def grants():
    depth = artifact("schemas/capability-grant.schema.json")["properties"]["authority_depth"]
    assert depth["minimum"] == 1
    resources = ("*", "a", "b")

    def edges(s):
        chain, revoked = s
        for child in resources:
            compatible = chain[-1] in ("*", child)
            if compatible and not revoked and len(chain) < 4:
                yield child, (chain + (child,), 0)
            else:
                yield child, s
        for ancestor in range(len(chain)):
            yield ancestor, (chain, revoked | (1 << ancestor))

    def check(s, action, t):
        def covers(selector):
            return {"a", "b", "other"} if selector == "*" else {selector}

        assert len(t[0]) <= 4 and s[1] & t[1] == s[1]
        for parent, child in zip(t[0], t[0][1:]):
            assert covers(child) <= covers(parent)
        if isinstance(action, str):
            legal = not s[1] and len(s[0]) < 4 and covers(action) <= covers(s[0][-1])
            assert (t != s) == legal

    return explore((("*",), 0), edges, check)


def concurrent_requests():
    registry = artifact("registry/contract-registry.json")["contact_current_contract"]
    assert registry["request_priority"] == "unsigned_jcs_actor_id_ascending"
    terminal = registry["outgoing_terminal_on_signed_response"]
    assert terminal == "superseded_by_incoming_response"
    results = []
    for case in artifact("fixtures/contact-round-kat.json")["cases"]:
        pair = case["contact_round"]["sorted_pair_member_ids"]
        refs = tuple(json.dumps(actor, sort_keys=True, separators=(",", ":")).encode() for actor in pair)
        assert refs[0] < refs[1]
        for founders in (refs, refs[:1]):
            def edges(s):
                incoming, outgoing, winner = s
                yield "conflict", s
                if not incoming:
                    yield "verified_request", (True, outgoing, winner)
                if incoming and outgoing == "pending":
                    yield "signed_accept", (incoming, (terminal, True), winner)
                    yield "signed_reject", (incoming, (terminal, False), winner)
                for ref, count in product(refs, range(5)):
                    allowed = outgoing == (terminal, True) and count == 4 and ref in founders
                    yield ("genesis", ref, count), (incoming, outgoing, winner or (ref if allowed else None))

            def check(s, action, t):
                if s[1] != "pending":
                    assert s[1] == t[1]
                if s[2] is not None:
                    assert t[2] == s[2]
                elif t[2] is not None:
                    assert s[1] == (terminal, True) and t[2] in founders and action == ("genesis", t[2], 4)

            paths = explore((False, "pending", None), edges, check)
            assert {winner for _, _, winner in paths if winner} == set(founders)
            results.append(paths)
    assert results
    return results


def keypackage():
    defs = artifact("schemas/keypackage-operations.schema.json")["$defs"]
    assert "recipient_durable_receipt" in defs["keypackage_consume_receipt"]["required"]
    assert "claim_attestation" in defs["mls_claim_finality_proof"]["required"]

    def edges(s):
        owner, welcomed, durable, terminal = s
        if not terminal:
            for caller in ("A", "B"):
                yield ("claim", caller), (owner or caller, welcomed, durable, terminal)
                if owner == caller:
                    yield "welcome", (owner, True, durable, terminal)
                    if welcomed:
                        yield "persist", (owner, True, True, terminal)
                    if durable:
                        yield ("consume", caller), (owner, True, True, caller)
            if owner and not welcomed:
                yield "verified disposal", (owner, False, False, "disposed")
        yield "pending finality", s
        yield "forged receipt", s
        yield "restart", s

    def check(s, action, t):
        if s[0]:
            assert s[0] == t[0]
        if s[3]:
            assert t == s
        if t[3] == "disposed":
            assert not t[1] and (s == t or action == "verified disposal")
        elif t[3]:
            assert t[0] == t[3] and s[1] and s[2]
        if action in ("pending finality", "forged receipt"):
            assert s == t

    return explore((None, False, False, None), edges, check)
