"""Reservation-authorized J1 join timeout compensation, racing Add, J2 reentry, G0->G1 handoff, and C disposal."""
from typing import NamedTuple


class State(NamedTuple):
    member: int = 1
    deadline: bool = False
    terminal: str = ""
    terminal_by: str = ""
    handoff: bool = False
    disposed: bool = False
    disposed_by: str = ""
    kp_state: str = "claimed"
    violation: str = ""


def safe(s):
    return (
        not s.violation
        and s.kp_state in ("claimed", "disposed")
        and s.disposed == (s.kp_state == "disposed")
        and s.terminal in ("", "Add", "Remove", "superseded")
        and (s.member == 1 or bool(s.terminal))
        and (not s.disposed or (bool(s.terminal) and s.disposed_by in ("G0", "G1")))
    )


def edges(s, mutate=False):
    authority = "G1" if s.handoff else "G0"

    # RealmAuthorityHandoff G0 -> G1 migrates unconsumed J1 escrow and any terminal decision.
    if not s.handoff:
        yield "transfer", s._replace(handoff=True)
    else:
        # Stale G0 late terminal disposal signature must be rejected by C after handoff.
        if mutate == "accept stale g0" and s.terminal and not s.disposed:
            yield "old authority", s._replace(
                disposed=True,
                disposed_by="G0",
                kp_state="disposed",
                violation="stale_g0_terminal_accepted",
            )
        else:
            yield "old authority", s

    if not s.deadline:
        yield "timeout", s._replace(deadline=True)

    if s.member == 1:
        # An independent membership Commit supersedes the original reservation.
        if mutate == "forget supersession" and not s.terminal:
            yield "leave", s._replace(member=0)
        else:
            yield "leave", s._replace(member=0, terminal=s.terminal or "superseded",
                                      terminal_by=s.terminal_by or authority)
    elif s.member == 0:
        yield "rejoin", s._replace(member=2)

    # Winning Add and timeout Remove(L) are mutually exclusive on J1.
    if not s.terminal and s.member == 1 and not s.deadline:
        yield "add", s._replace(terminal="Add", terminal_by=authority)
    elif mutate == "add after remove" and s.terminal == "Remove":
        yield "late add", s._replace(terminal="Add", violation="terminal_overwritten")
    else:
        yield "late add", s

    if s.deadline and not s.terminal and s.member == 1:
        yield "compensate", s._replace(member=0, terminal="Remove", terminal_by=authority)
    elif (mutate is True or mutate == "compensate wrong head") and s.deadline and s.terminal == "superseded" and s.member != 1:
        yield "compensate", s._replace(
            member=0,
            terminal="Remove",
            terminal_by=authority,
            violation="compensated_non_j1_head",
        )
    elif mutate == "double terminal" and s.deadline and s.terminal == "Add":
        yield "compensate", s._replace(
            member=0,
            terminal="Remove",
            terminal_by=authority,
            violation="double_terminal_commit",
        )

    # Current governance authority signs verifiable (J1, claim_id, winning_terminal_commit_id) to C;
    # C disposes KeyPackage idempotently and never re-publishes a claimed/disposed KeyPackage.
    if s.terminal:
        yield "receipt", s._replace(
            disposed=True,
            disposed_by=s.disposed_by or authority,
            kp_state="disposed",
        )

    if mutate == "republish disposed kp" and s.disposed:
        yield "republish", s._replace(kp_state="published", violation="republished_disposed_kp")
    else:
        yield "republish", s


def check(s, action, t):
    assert safe(t)
    assert not s.terminal or s.terminal == t.terminal
    assert not s.disposed or t.disposed
    if s.member == 2:
        assert t.member == 2
    if action == "compensate":
        assert s.member == 1 and s.deadline and not s.terminal
    if action in ("old authority", "late add", "republish"):
        assert t == s
