"""Human pairing dual proofs, recycled short-code claim dedup, 3 PCR crash points, and reconfirm."""
from typing import NamedTuple


class State(NamedTuple):
    request_seq: int = 0
    qr_preview_a: int = 0
    auth_a_active: bool = True
    dedup_c1: bool = False
    claimant: str = ""
    intent: str = ""
    committed: str = ""
    backfilled: bool = False
    reply: str = ""
    revoked: bool = False
    recycled: bool = False
    commits: int = 0
    crash: str = ""
    reconfirmed: bool = False
    violation: str = ""


def safe(s):
    return (
        not s.violation
        and s.commits <= 1
        and s.recycled == (s.request_seq == 2)
        and (not s.dedup_c1 or s.auth_a_active)
        and (
            not s.committed
            or (s.committed == s.intent and s.commits == 1 and s.claimant in ("", s.committed))
        )
        and (not s.backfilled or bool(s.committed))
        and (not s.reply or (s.reply == s.committed and s.backfilled))
        and (not s.reconfirmed or bool(s.committed))
    )


def edges(s, mutate=False):
    # Anonymous resolve.v1 preview never claims or mutates state.
    yield "preview", s

    if s.request_seq == 0:
        # create.v1: target_proof (no device_generation) + candidate_pop (with device_generation);
        # algorithms must be pre-sorted before signing and verified without rewriting raw bytes.
        yield "create", s._replace(request_seq=1)
        if mutate == "rewrite unsorted algorithms":
            yield "reject unsorted algorithms", s._replace(
                request_seq=1, violation="rewrote_unsorted_algorithms"
            )
        else:
            yield "reject unsorted algorithms", s
        if mutate == "accept mismatched dual proofs":
            yield "reject mismatched dual proofs", s._replace(
                request_seq=1, violation="mismatched_dual_proofs"
            )
        else:
            yield "reject mismatched dual proofs", s
        return

    # Same-account active-device authenticated resolve.v1 returns frozen dual proofs without claiming.
    if not s.committed and s.auth_a_active and s.qr_preview_a != s.request_seq:
        yield ("resolve auth", "A"), s._replace(qr_preview_a=s.request_seq)

    if not s.revoked:
        yield "revoke", s._replace(revoked=True)

    # Approver A's device_authorize_event_id can expire/revoke independently before A commits.
    if s.auth_a_active and s.committed != "A":
        next_claimant = "" if s.claimant == "A" else s.claimant
        next_intent = "" if s.intent == "A" else s.intent
        yield "expire auth A", s._replace(
            auth_a_active=False,
            dedup_c1=False,
            claimant=next_claimant,
            intent=next_intent,
        )

    # Three distinct crash points around the single PCR authorization commit point.
    if not s.crash:
        if s.backfilled and not s.reply:
            yield "before reply", s._replace(crash="before reply")
        elif s.committed and not s.backfilled:
            yield "after commit", s._replace(crash="after commit")
        elif s.intent and not s.committed:
            yield "before commit", s._replace(crash="before commit")

    # While commit outcome is unresolved across crash/backfill, status returns temporarily_unavailable.
    if (s.intent and not s.committed) or (s.committed and not s.backfilled):
        yield "temporarily unavailable", s

    # reconfirm.v1 interleaving: copies candidate_pop_signature only for active unrevoked PCR auth.
    if s.committed and not s.revoked:
        yield "reconfirm", s._replace(reconfirmed=True)
    elif mutate == "uncommitted reconfirm":
        yield "reject reconfirm", s._replace(reconfirmed=True, violation="invalid_reconfirm")
    else:
        yield "reject reconfirm", s

    if s.committed:
        if not s.backfilled:
            yield "backfill", s._replace(backfilled=True)
            if (mutate is True or mutate == "double commit") and s.crash == "after commit":
                yield "retry", s._replace(commits=min(2, s.commits + 1))
        else:
            yield "recover", s._replace(reply=s.committed)
    elif not s.revoked:
        # Post-recycle pairing is NOT blocked: request_seq==2 proceeds through claim, approve, commit.
        for device in ("A", "B"):
            eligible = s.auth_a_active if device == "A" else True
            if not eligible:
                if mutate == "expired approver claims" and not s.claimant and not s.intent:
                    yield ("claim", device, "stale"), s._replace(
                        claimant=device, violation="expired_approver_accepted"
                    )
                else:
                    yield ("reject expired auth", device), s
                continue

            req_claim_key = "c1" if (device == "A" and s.request_seq == 1) else f"c_{device}_{s.request_seq}"
            if not s.claimant and not s.intent:
                yield ("claim", device, req_claim_key), s._replace(
                    claimant=device,
                    dedup_c1=s.dedup_c1 or (device == "A" and req_claim_key == "c1"),
                )
            elif s.claimant == device:
                # Same-key idempotent claim replay while active; mismatched payload -> 409.
                yield ("retry claim", req_claim_key), s
                yield ("claim conflict 409", req_claim_key), s

            if not s.intent and s.claimant in ("", device):
                yield ("approve", device), s._replace(intent=device)

        # Stale QR approve against replaced request 1 must be rejected on request 2.
        if s.request_seq == 2 and s.qr_preview_a == 1 and not s.intent:
            if mutate == "accept replaced qr approve":
                yield "replaced qr approve", s._replace(
                    intent="A", violation="replaced_qr_approved_new_request"
                )
            else:
                yield "replaced qr approve", s

        if s.intent:
            eligible = s.auth_a_active if s.intent == "A" else True
            if eligible:
                yield "commit", s._replace(committed=s.intent, commits=s.commits + 1, qr_preview_a=0)
        elif s.request_seq == 1:
            # Request 1 expires; 8-char pairing_code tombstone is cleaned and reused by Request 2,
            # while A's minimal dedup key "c1" survives until A's device_authorize_event_id expires.
            yield "expire and reuse code", s._replace(
                request_seq=2,
                recycled=True,
                claimant="",
                intent="",
                crash="",
            )

    # Late retry of old claim_request_id="c1" after 8-char pairing_code reuse on Request 2:
    # must hit minimal dedup ledger first and return 404 without claiming Request 2.
    if s.request_seq == 2 and s.dedup_c1:
        if mutate == "forget claim dedup" and not s.claimant and not s.intent and not s.committed:
            yield ("late old claim 404", "c1"), s._replace(
                claimant="A", violation="stale_claim_claimed_reused_code"
            )
        else:
            yield ("late old claim 404", "c1"), s


def check(s, action, t):
    assert safe(t)
    if action in (
        "preview",
        "temporarily unavailable",
        "reject unsorted algorithms",
        "reject mismatched dual proofs",
        "reject reconfirm",
        "replaced qr approve",
    ):
        assert t == s
    if isinstance(action, tuple) and action[0] in (
        "retry claim",
        "claim conflict 409",
        "late old claim 404",
        "reject expired auth",
    ):
        assert t == s
    if s.revoked:
        assert s.committed == t.committed
    if s.committed:
        assert t.committed == s.committed
