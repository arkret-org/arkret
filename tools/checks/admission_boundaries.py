"""Reference projections over already verified facts; no authority is inferred here."""

from dataclasses import dataclass
from math import inf

MIB = 1 << 20
LIMITS = (MIB, 4*MIB, 4*MIB, 8*MIB, 8*MIB, 16*MIB, 16*MIB)


def checked(value):
    return value if 0 <= value < 1 << 64 else inf


def b64(n):
    numerator = checked(n * 4 + 2)
    return numerator // 3 if numerator != inf else inf


@dataclass(frozen=True)
class Cut:
    slots: int
    occupied: int
    handshake: int
    tree: int
    leaf: int
    info: int
    event: int
    self_outer: int
    peer_outer: int | None
    inline_tree: bool = False

    def reserve(self, n=1):
        """Inputs already include maxima over applicable submitters and route evidence."""
        if not 1 <= self.occupied <= self.slots or not 1 <= n < self.occupied:
            raise ValueError("invalid tree or remove set")
        d = (self.slots - 1).bit_length()
        m = checked(self.handshake + 7*n + 40*d + 88*(self.occupied - 1))
        t = checked(self.tree + 4 + self.leaf + 2 + 78*d)
        i = checked(self.info + (t if self.inline_tree else 0))
        v = checked(self.event + b64(m))
        common = checked(v + b64(i) + b64(t))
        local = checked(self.self_outer + common)
        peer = 0 if self.peer_outer is None else checked(self.peer_outer + common)
        return v, i, t, local, peer, local, peer

    def single(self):
        return (0,) * len(LIMITS) if self.occupied == 1 else self.reserve()


def exceeds(vector, limits=LIMITS):
    return any(x > y for x, y in zip(vector, limits, strict=True))


def admit(before, after, actual, *, pure_cleanup=False, successor=None):
    if exceeds(actual):
        return "payload_too_large"
    if pure_cleanup:
        return "accepted"
    new = after.single()
    if (before is None or after.occupied > before.occupied or
            after.slots > before.slots or exceeds(new, before.single())) and exceeds(new):
        return "failed_precondition"
    if successor is not None:
        replacement, old_count = successor
        if old_count and exceeds(replacement.reserve(old_count)):
            return "failed_precondition"
    return "accepted"


def approval(*, signed, current, revision=True, fresh=True, unused=True,
             history=False, evidence=True):
    """Called after verifying the target, action, caller and disclosure gates."""
    if history:
        return "original" if evidence else "unverifiable"
    if not (signed and signed == current and revision and fresh and unused and evidence):
        return "no_effect"
    return "consume"


def direct(*, binding=True, approved=False, verified=True, current_base=True,
           installed=True, old_leaves=0, ordinary_state=False):
    if not binding or not verified:
        return "blocked"
    if not approved:
        return "add_welcome" if ordinary_state else "blocked"
    if not current_base:
        return "lost_cas"
    if not installed:
        return "quarantined"
    return "cleanup" if old_leaves else "external_commit"


def manifest(visible, supplied, private=False):
    return (bool(visible) and (not private or len(visible) == 1)
            and len(visible) == len(supplied) and set(supplied) == visible)


def widget(*, isolated=True, enforceable=True, authorized=True, same_instance=True,
           trusted_origin=True, hops=(True,)):
    return (isolated and enforceable and authorized and same_instance and trusted_origin
            and bool(hops) and all(hops))


def agent(source, target, *, rights=True, context_matches=True, registered=False,
          mounted=False, direction=False, disclosure=False, external_tool=False):
    if not rights or not context_matches or external_tool:
        return False
    return source == target or (registered and mounted and direction and disclosure)


def leg(created, committed, expires, *, entering=True):
    return not entering or max(created, committed) < expires


def private_slots(limit, actions):
    states = {}
    for key, action in actions:
        if action == "create":
            if key not in states and sum(x != "terminal" for x in states.values()) < limit:
                states[key] = "active"
        elif key in states and states[key] != "terminal":
            states[key] = action
    return states


def reaction_context(actor, instant, *, original=None):
    """Projection for one fixed epoch, target, scope and normalized emoji."""
    return original if original is not None else (actor, instant // 3600000)
