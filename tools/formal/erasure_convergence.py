"""Bounded cross-Station erasure convergence, legal-hold successor, and G0->G1 handoff rerouting.

Models zh/models/realm-and-space.md section 2.6.2 and zh/identity/account-lifecycle.md section 8:
- Peer P1 with mandatory lower-bound B_origin(P1)={"log"} starts manifest_pending, cannot claim
  no_applicable_boundaries or omit "log", and may transition through blocked_by_legal_hold (H1) to
  a single post-release completion successor (H2) with out-of-order H2-before-H1 arrival.
- Peer P2 with empty lower-bound B_origin(P2)=set() starts manifest_pending (never pre-completed)
  and settles via either a sole no_applicable_boundaries proof or a single execution boundary with
  strict mutual exclusion against dual empty proofs or mixed empty/execution receipts.
- Event-branch governance handoff G0 -> sealing (503 revision_unavailable) -> G1 / G_self (409
  erasure_feedback_origin_superseded) reroutes in-flight feedback without false quarantine,
  old-origin post-seal acceptance, or network fanout when the peer itself assumed governance.
"""

from __future__ import annotations

from typing import NamedTuple


class State(NamedTuple):
    # Governance tenure for Event-branch feedback routing:
    # "g0_active" -> "handoff_sealing" -> "g1_external" | "g1_self_p1"
    governance: str = "g0_active"
    # P1 (B_origin={"log"}): manifest state ("pending" | "verified")
    p1_manifest: str = "pending"
    # P1 local execution / hold state: "none" | "held_h1" | "released_h2"
    p1_local: str = "none"
    # P1 outbound feedback target: "" | "g0" | "g1" | "settled" | "quarantined"
    p1_target: str = ""
    # P1 outbound receipt payload currently queued: "" | "h1" | "h2"
    p1_payload: str = ""
    # Authoritative ledger for P1 on current origin: "" | "h1" | "h2" | "h2_with_late_h1"
    p1_ledger: str = ""
    # P2 (B_origin=empty): manifest state ("pending" | "empty_verified" | "exec_verified")
    p2_manifest: str = "pending"
    # P2 authoritative ledger count of accepted distinct receipts
    p2_receipts: int = 0
    # Explicit safety violation marker for fault-injection verification
    violation: str = ""


def all_completed(s: State) -> bool:
    p1_done = s.p1_manifest == "verified" and s.p1_ledger in ("h2", "h2_with_late_h1")
    p2_done = s.p2_manifest in ("empty_verified", "exec_verified") and s.p2_receipts == 1
    return p1_done and p2_done and not s.violation


def safe(s: State) -> bool:
    if s.violation:
        return False
    # In-flight handoff 503 or 409 origin_superseded must never quarantine valid feedback.
    if s.p1_target == "quarantined":
        return False
    # Empty-manifest peer never records more than one winning receipt or mixed branches.
    if s.p2_manifest == "empty_verified" and s.p2_receipts != 1:
        return False
    if s.p2_manifest == "pending" and s.p2_receipts != 0:
        return False
    # P1 has mandatory lower-bound {"log"} and cannot verify without recording H1 or H2 on "log".
    if s.p1_manifest == "verified" and s.p1_ledger not in ("h1", "h2", "h2_with_late_h1"):
        return False
    return True


def edges(s: State, mutate: object = False):
    if all_completed(s):
        return

    if mutate is True or mutate == "early_complete_without_peer":
        if s.p2_manifest == "pending":
            yield "premature_complete", s._replace(
                p1_manifest="verified",
                p1_ledger="h2",
                violation="completed_while_peer_manifest_pending",
            )

    # Governance handoff progression: G0 active -> sealing (503) -> G1 external or P1 self-takeover.
    if s.governance == "g0_active":
        yield "begin_handoff_seal", s._replace(governance="handoff_sealing")
    elif s.governance == "handoff_sealing":
        yield "activate_handoff_g1", s._replace(governance="g1_external")
        yield "activate_handoff_self_p1", s._replace(governance="g1_self_p1")

    # P2 (empty mandatory lower-bound): independent verification produces either sole empty proof
    # or single execution completion; conflicting / second receipts are rejected without mutation.
    if s.p2_manifest == "pending":
        yield "p2_deliver_empty_proof", s._replace(p2_manifest="empty_verified", p2_receipts=1)
        yield "p2_deliver_exec_completed", s._replace(p2_manifest="exec_verified", p2_receipts=1)
    elif s.p2_manifest == "empty_verified":
        if mutate == "dual_empty_manifest":
            yield "p2_conflicting_second_empty", s._replace(
                p2_receipts=2,
                violation="coexisting_distinct_empty_proofs",
            )
        else:
            yield "p2_reject_conflicting_receipt", s

    # P1 (mandatory lower-bound B_origin={"log"}): empty proof attempt is always rejected.
    if s.p1_manifest == "pending":
        if mutate == "bypass_mandatory_lower_bound":
            yield "p1_forged_empty_manifest", s._replace(
                p1_manifest="verified",
                p1_ledger="",
                violation="mandatory_lower_bound_omitted",
            )
        else:
            yield "p1_reject_empty_below_floor", s

    # P1 local execution: either direct completion (h2 without hold) or hold (h1) -> release (h2).
    if s.p1_local == "none":
        initial_target = "g0"
        yield "p1_local_hold_h1", s._replace(
            p1_local="held_h1",
            p1_target=initial_target,
            p1_payload="h1",
        )
        yield "p1_local_complete_h2", s._replace(
            p1_local="released_h2",
            p1_target=initial_target,
            p1_payload="h2",
        )
    elif s.p1_local == "held_h1":
        # Legal hold release produces successor H2 superseding H1; H2 may be sent even if H1 was
        # still undelivered (out-of-order H2 before late H1).
        next_target = "g1" if s.governance == "g1_external" else "g0"
        yield "p1_release_hold_issue_h2", s._replace(
            p1_local="released_h2",
            p1_target=next_target,
            p1_payload="h2",
        )

    # Delivery and G0 -> G1 handoff rerouting for P1 single-hop feedback.
    if s.p1_target in ("g0", "g1") and s.p1_payload in ("h1", "h2"):
        if s.p1_target == "g0" and s.governance == "g0_active":
            next_ledger = "h2" if s.p1_payload == "h2" else ("h2_with_late_h1" if s.p1_ledger == "h2" else "h1")
            yield "deliver_to_active_g0", s._replace(
                p1_manifest="verified",
                p1_ledger=next_ledger,
                p1_target="settled" if s.p1_payload == "h2" else "",
                p1_payload="" if s.p1_payload == "h2" else s.p1_payload,
            )
        elif s.p1_target == "g0" and s.governance == "handoff_sealing":
            # 503 revision_unavailable: retain pending_delivery without quarantine.
            if mutate == "quarantine_on_sealing_503":
                yield "sealing_503", s._replace(
                    p1_target="quarantined",
                    violation="quarantined_on_handoff_503",
                )
            else:
                yield "sealing_503_backoff", s
        elif s.p1_target == "g0" and s.governance in ("g1_external", "g1_self_p1"):
            # Old G0 returns 409 erasure_feedback_origin_superseded -> resync RealmAuthorityBundle.
            if mutate == "accept_on_superseded_g0":
                yield "stale_g0_accept", s._replace(
                    p1_target="settled",
                    violation="superseded_g0_accepted_new_feedback",
                )
            elif mutate == "quarantine_on_superseded_origin":
                yield "superseded_409_quarantine", s._replace(
                    p1_target="quarantined",
                    violation="quarantined_on_origin_superseded",
                )
            elif s.governance == "g1_external":
                yield "reroute_feedback_to_g1", s._replace(p1_target="g1")
            else:
                # Self-takeover: cancel outbound row and settle locally with zero network fanout.
                next_ledger = "h2" if s.p1_payload == "h2" else ("h2_with_late_h1" if s.p1_ledger == "h2" else "h1")
                yield "settle_locally_on_self_takeover", s._replace(
                    p1_manifest="verified",
                    p1_ledger=next_ledger,
                    p1_target="settled" if s.p1_payload == "h2" else "",
                    p1_payload="" if s.p1_payload == "h2" else s.p1_payload,
                )
        elif s.p1_target == "g1" and s.governance == "g1_external":
            next_ledger = "h2" if s.p1_payload == "h2" else ("h2_with_late_h1" if s.p1_ledger == "h2" else "h1")
            yield "deliver_to_active_g1", s._replace(
                p1_manifest="verified",
                p1_ledger=next_ledger,
                p1_target="settled" if s.p1_payload == "h2" else "",
                p1_payload="" if s.p1_payload == "h2" else s.p1_payload,
            )

    # Late H1 arrival after H2 already won on the active origin: stored for audit, winner stays H2.
    if s.p1_ledger == "h2" and s.p1_local == "released_h2":
        if mutate == "late_h1_reverts_h2":
            yield "deliver_late_h1", s._replace(
                p1_ledger="h1",
                violation="late_blocked_predecessor_reverted_successor",
            )
        else:
            yield "deliver_late_h1", s._replace(p1_ledger="h2_with_late_h1")
            yield "reject_third_successor_h3", s


def check(s: State, action: str, t: State) -> None:
    assert safe(t), f"unsafe state after {action}: {t}"
    # Monotonicity: once H2 wins on P1, the winning outcome never regresses to H1 or empty.
    if s.p1_ledger in ("h2", "h2_with_late_h1"):
        assert t.p1_ledger in ("h2", "h2_with_late_h1")
    # Once a peer manifest is verified, it never reverts to pending or switches empty/exec class.
    if s.p1_manifest == "verified":
        assert t.p1_manifest == "verified"
    if s.p2_manifest != "pending":
        assert t.p2_manifest == s.p2_manifest
    # Rejection actions must have zero side effects.
    if action in (
        "p1_reject_empty_below_floor",
        "p2_reject_conflicting_receipt",
        "reject_third_successor_h3",
        "sealing_503_backoff",
    ):
        assert t == s
