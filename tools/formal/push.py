"""FSM-8: one tenant/device, two installations, at most two in-flight messages."""
from typing import NamedTuple

from . import artifact, explore


class State(NamedTuple):
    revision: int = 0
    pointer: int = 0
    gateway: int = 0
    dead: int = 0
    installed: int = 0
    pending: tuple = ()
    network: tuple = ()
    failure: str = ""
    rejected: str = ""


# Each step is a frozen (revision, verb, registration) tuple. Terminal
# rejection is durable for its exact request; timeout is never rejection.
def edges(s, fault):
    if not s.pending:
        if s.revision < 2 and s.pointer == s.revision:
            n = s.revision + 1
            yield "register", s._replace(revision=n, pending=((n, "install", n),))
        if s.pointer and s.revision < 3:
            yield "logout", s._replace(revision=3, pending=((3, "revoke", s.pointer),))
    yield "restart", s._replace(network=())
    if len(s.network) < 2:
        for step in s.pending:
            yield "retry", s._replace(network=tuple(sorted(s.network + ((step, "request"),))))
    for i, (step, kind) in enumerate(s.network):
        rev, verb, target = step
        rest = s.network[:i] + s.network[i + 1:]
        t = s._replace(network=rest)
        yield "lost", t
        yield "wrong binding", t
        if kind == "request":
            if verb == "revoke":
                t = t._replace(dead=t.dead | target, gateway=0 if t.gateway == target else t.gateway)
                result = "ok"
            elif t.installed & target:
                result = "ok"  # archived receipt even after replacement
            elif target == 2 and t.rejected:
                result = t.rejected
            elif t.dead & target:
                result = "rejected"
            elif target == 2 and fault:
                result = fault
                t = t._replace(rejected=fault)
                if fault == "missing":
                    t = t._replace(gateway=0, dead=t.dead | 1)
            else:
                t = t._replace(gateway=target, installed=t.installed | target, dead=t.dead | t.gateway)
                result = "ok"
            yield ("gateway", step), t._replace(network=tuple(sorted(rest + ((step, result),))))
        elif step not in s.pending:
            yield ("late", step), t
        elif kind == "ok" and verb == "install":
            yield "publish", t._replace(pointer=target, pending=())
        elif kind == "ok":
            pending = tuple(x for x in t.pending if x != step)
            clear = not pending and (rev == 3 or t.failure == "missing")
            yield "fence", t._replace(pending=pending, pointer=0 if clear else t.pointer)
        else:
            targets = (1, 2) if kind == "missing" else (2,)
            yield kind, t._replace(failure=kind, pending=tuple((rev, "revoke", n) for n in targets))


def check(s, action, t):
    assert t.revision >= s.revision and t.dead & s.dead == s.dead
    assert not t.dead & t.gateway
    if action == "wrong binding" or isinstance(action, tuple) and action[0] == "late":
        assert s._replace(network=t.network) == t
    if s.rejected:
        assert t.rejected == s.rejected and not t.installed & 2
    if t.failure == "collision" and t.revision == 2:
        assert t.pointer == t.gateway == 1
    if t.failure == "missing" and t.revision == 2:
        assert t.pointer == (1 if t.pending else 0)
        if not t.pending:
            assert t.dead == 3
    if not t.pending:
        assert t.pointer == t.gateway
    if action == "publish":
        assert t.pointer == t.gateway == t.revision


def run(fault=""):
    defs = artifact("schemas/push-operations.schema.json")["$defs"]
    for name in ("push_registration_handoff_active", "push_registration_handoff_revoked",
                 "push_registration_installation_receipt", "device_route", "push_gateway_submission_outcome"):
        assert "device_id" not in defs[name]["properties"]
        assert "push_registration_handle" in defs[name]["required"]
        assert defs[name]["additionalProperties"] is False
    receipt = defs["push_registration_installation_receipt"]
    assert {"request_digest", "push_registration_handle", "push_target_id", "state",
            "source_station_id", "destination_gateway_id", "proof"} <= set(receipt["required"])
    assert "supersedes_push_registration_handle" in defs["push_registration_handoff_active"]["properties"]
    paths = explore(State(), lambda s: edges(s, fault), check)
    assert any(s.revision == 2 and not s.pending and s.failure == fault for s in paths)
    assert any(len(s.network) == 2 and s.network[0] == s.network[1] and
               s.network[0][1] == "ok" for s in paths)
    return paths
