"""EndpointLivenessAttestation dual upper bound, G revocation precedence, and depth=2 parent vs root race."""
from typing import NamedTuple

from tools.checks.identity_clock import liveness, rule

ATTESTED_AT_MS = 0
SKEW_TOLERANCE_MS, _WINDOW = rule("endpoint_attestation")
LIVENESS_WINDOW_MS = _WINDOW["max_lifetime_ms"]
PARENT_CERT_EXPIRES_AT_MS = 25_000
LEAF_CERT_EXPIRES_AT_MS = 60_000
MIN_CHAIN_CERT_EXPIRES_AT_MS = min(PARENT_CERT_EXPIRES_AT_MS, LEAF_CERT_EXPIRES_AT_MS)
DUAL_CAP_EXPIRES_AT_MS = min(ATTESTED_AT_MS + LIVENESS_WINDOW_MS, MIN_CHAIN_CERT_EXPIRES_AT_MS)
WELCOME_CEILING_MS = 300_000


class State(NamedTuple):
    now: int = 0
    parent_revoked: bool = False
    root_revoked: bool = False
    parent_known: bool = False
    root_known: bool = False
    accepted: bool = False
    welcome_persisted: bool = False
    welcome: bool = False  # delivery, distinct from atomic acceptance
    violation: str = ""

    @property
    def revoked(self):
        return self.parent_revoked or self.root_revoked

    @property
    def known(self):
        return self.parent_known or self.root_known


def safe(s):
    return (
        not s.violation
        and (not s.parent_known or s.parent_revoked)
        and (not s.root_known or s.root_revoked)
        and s.welcome_persisted == s.accepted
        and (not s.welcome or s.accepted)
    )


def liveness_attestation_valid(now, attested_at, expires_at, min_chain_cert_expires_at, known_revoked):
    """Verify G reception formula: dual upper bound, registered skew on attested_at only, and revocation fence."""
    if min_chain_cert_expires_at is not None and expires_at > min_chain_cert_expires_at:
        return False
    return liveness(True, attested_at, expires_at, now, history=False, revoked=known_revoked)


def edges(s, mutate=False):
    # delegation_depth = 2: concurrent parent (depth=1) vs root (depth=0 / generation fence) revocations.
    if not s.parent_revoked:
        yield "parent revoked", s._replace(parent_revoked=True)
    elif not s.parent_known:
        yield "observe parent", s._replace(parent_known=True)

    if not s.root_revoked:
        yield "root revoked", s._replace(root_revoked=True)
    elif not s.root_known:
        yield "observe root", s._replace(root_known=True)

    for clock in (24_999, 25_000, 29_000, 30_000, 299_999, 300_000):
        if clock > s.now:
            yield ("tick", clock), s._replace(now=clock)

    # Valid dual-capped EndpointLivenessAttestation: expires_at <= min(attested_at + 30_000, min_chain_cert_expires_at).
    if not s.accepted and liveness_attestation_valid(
        s.now, ATTESTED_AT_MS, DUAL_CAP_EXPIRES_AT_MS, MIN_CHAIN_CERT_EXPIRES_AT_MS, s.known
    ):
        # Commit and the durable Welcome are one transaction. Delivery can lag.
        yield "add", s._replace(accepted=True, welcome_persisted=mutate != "split welcome")
        yield "rollback", s
    elif (mutate is True or mutate == "liveness overrides revocation") and not s.accepted and s.now < DUAL_CAP_EXPIRES_AT_MS and s.known:
        yield "add", s._replace(accepted=True, violation="revocation_fence_overridden")

    # Overlong attestation signed with expires_at = 29_000ms (<= 30_000ms window, > 25_000ms parent cert expiry):
    # G must enforce dual upper bound at reception and reject initial acceptance.
    if not s.accepted and s.now < 29_000 and not s.known:
        if mutate == "skip chain cap" and s.now >= MIN_CHAIN_CERT_EXPIRES_AT_MS:
            yield "overlong chain attestation", s._replace(
                accepted=True, violation="exceeded_min_chain_cert_expiry"
            )
        else:
            yield "overlong chain attestation", s

    # Registered skew tolerance applies only to attested_at, never extending expires_at.
    if not s.accepted and DUAL_CAP_EXPIRES_AT_MS <= s.now < DUAL_CAP_EXPIRES_AT_MS + SKEW_TOLERANCE_MS and not s.known:
        if mutate == "skew extends expiry":
            yield "skewed expired attestation", s._replace(
                accepted=True, violation="skew_extended_expires_at"
            )
        else:
            yield "skewed expired attestation", s

    # Exact replay of an already-accepted event restores the historical ledger entry without re-authorizing.
    if s.accepted:
        yield "replay accepted", s

    if s.accepted and not s.known and s.now < WELCOME_CEILING_MS and not s.welcome:
        yield "welcome", s._replace(welcome=True)
    elif mutate == "welcome after revocation" and s.accepted and s.known and not s.welcome:
        yield "welcome", s._replace(welcome=True, violation="welcome_after_revocation")


def check(s, action, t):
    assert safe(t)
    assert not s.accepted or t.accepted
    if action in ("add", "welcome"):
        assert not s.known
    if action == "rollback":
        assert s == t
    if action == "add":
        assert s.now < DUAL_CAP_EXPIRES_AT_MS
    if action in ("overlong chain attestation", "skewed expired attestation", "replay accepted"):
        assert s == t
