"""H-attested request_event_id lock, direct confirm vs request approval, 4-intent dispatch, and handoff."""
from typing import NamedTuple


class State(NamedTuple):
    now: int = 0
    winner: str = ""
    executed: str = ""
    direct_confirmed: bool = False
    switched: bool = False
    verified_term: str = ""
    todo_closed: bool = False
    violation: str = ""


def safe(s):
    return (
        not s.violation
        and s.winner in ("", "A", "B", "closed_expired")
        and (not s.executed or s.executed == s.winner)
        and (s.winner != "closed_expired" or s.now > 2)
        and (not s.verified_term or bool(s.winner))
        and (not s.todo_closed or (bool(s.winner) and s.verified_term in ("G0", "G1")))
    )


def dispatch_terminal_intent(s, intent, device="", authorized=True, mutate=False):
    """Four-intent dispatch when (controller_actor_id, realm_id, request_event_id) has a terminal record."""
    if not authorized:
        if mutate == "leak unauthorized terminal":
            return 200, s.winner, s._replace(violation="unauthorized_terminal_disclosure")
        return 404, "not_found", s
    if intent in ("read_exact", "settle"):
        if intent == "settle" and (mutate is True or mutate == "overwrite winner on settle") and s.winner in ("A", "B"):
            return 200, "closed_expired", s._replace(winner="closed_expired", violation="overwrote_approved_winner")
        return 200, s.winner, s
    if intent == "approve":
        if s.winner in ("A", "B"):
            if device == s.winner:
                return 200, f"approved_{s.winner}", s
            if mutate == "competing approve 200":
                return 200, f"approved_{device}", s._replace(violation="competing_approve_reported_200")
            return 409, "agent_request_already_approved", s
        if s.winner == "closed_expired":
            if mutate == "late approve overwrites expired":
                return 200, f"approved_{device}", s._replace(
                    winner=device, violation="late_approve_overwrote_expired"
                )
            return 409, "agent_request_terminal_closed", s
    raise ValueError(f"unexpected terminal dispatch: intent={intent!r}, winner={s.winner!r}")


def edges(s, mutate=False):
    if s.now < 3:
        yield "advance", s._replace(now=s.now + 1)
    if not s.switched:
        yield "transfer", s._replace(switched=True)

    # Request-bound approval must match H-signed HomeRequestAttestation and descriptor digest (request_id <-> request_event_id);
    # missing attestation or swapped request_id must be rejected without downgrading to direct confirm.
    if mutate == "accept swapped request" and not s.winner:
        yield "swapped request", s._replace(winner="A", violation="swapped_request_id_accepted")
    else:
        yield "swapped request", s

    if mutate == "downgrade missing attestation":
        yield "missing attestation", s._replace(
            direct_confirmed=True, violation="downgraded_missing_attestation"
        )
    else:
        yield "missing attestation", s

    # Direct non-request confirmation (no request_id, no H attestation): binds (approval_id, approval_nonce,
    # approved_event_id), executes target event once, and never writes request winner or closes request todo.
    if not s.direct_confirmed:
        yield "direct confirm", s._replace(direct_confirmed=True)
    elif mutate == "double direct execute":
        yield "replay direct confirm", s._replace(violation="double_direct_execution")
    else:
        yield "replay direct confirm", s

    if not s.winner:
        yield "read", s
        for device, ceiling in (("A", 1), ("B", 2)):
            if s.now <= ceiling:
                yield ("win", device), s._replace(winner=device)
        if s.now > 2:
            yield "seal", s._replace(winner="closed_expired")
        elif mutate == "premature settle":
            yield "seal", s._replace(winner="closed_expired", violation="premature_settle_accepted")
    else:
        # Four-intent terminal dispatch on existing terminal record.
        yield "read", dispatch_terminal_intent(s, "read_exact", authorized=True, mutate=mutate)[2]
        yield "unauthorized read", dispatch_terminal_intent(s, "read_exact", authorized=False, mutate=mutate)[2]
        if s.now > 2:
            yield "seal", dispatch_terminal_intent(s, "settle", authorized=True, mutate=mutate)[2]

        for device, ceiling in (("A", 1), ("B", 2)):
            if s.winner == device:
                yield "exact retry", dispatch_terminal_intent(
                    s, "approve", device=device, authorized=True, mutate=mutate
                )[2]
                if s.now <= ceiling and not s.executed:
                    yield "execute", s._replace(executed=device)
                elif mutate == "execute past ceiling" and s.now > ceiling and not s.executed:
                    yield "execute", s._replace(executed=device, violation="executed_past_approve_ceiling")
            elif s.winner in ("A", "B"):
                yield ("reject competing approval", device), dispatch_terminal_intent(
                    s, "approve", device=device, authorized=True, mutate=mutate
                )[2]
            else:
                yield ("reject late approval", device), dispatch_terminal_intent(
                    s, "approve", device=device, authorized=True, mutate=mutate
                )[2]

        # Across G0 -> G1 handoff (or lost settle response), H must verify authoritative state from current G
        # before closing its local pending request todo.
        current_term = "G1" if s.switched else "G0"
        if s.verified_term != current_term:
            yield "verify terminal", s._replace(verified_term=current_term)
        if s.verified_term == current_term and not s.todo_closed:
            yield "close todo", s._replace(todo_closed=True)
        elif mutate == "close todo without g1 readback" and s.switched and not s.todo_closed:
            yield "close todo", s._replace(todo_closed=True, violation="closed_todo_without_g1_readback")


def check(s, action, t):
    assert safe(t)
    assert not s.winner or t.winner == s.winner
    if action == "execute":
        assert s.now <= {"A": 1, "B": 2}[s.winner] and not s.executed
    if action == "seal" and not s.winner:
        assert s.now > 2 and t.winner == "closed_expired"
    if action in (
        "swapped request",
        "missing attestation",
        "replay direct confirm",
        "read",
        "unauthorized read",
        "exact retry",
    ):
        assert s == t
    if isinstance(action, tuple) and action[0] in ("reject competing approval", "reject late approval"):
        assert s == t
