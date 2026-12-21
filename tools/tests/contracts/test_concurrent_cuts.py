"""Bounded concurrent protocol models: positive race witnesses, safety FiniteFailureTraces, and FairLassoTraces."""
import unittest

from tools.formal import (
    VERIFIED_NO_COUNTEREXAMPLE,
    Edge,
    FairLassoTrace,
    FiniteFailureTrace,
    agent_ceiling,
    explore,
    handoff_inflight,
    idempotency_and_ws_slots,
    mls_join_compensation,
    pairing_reconfirm,
    rotation,
    search,
    uaa_mls_race,
    verify_counterexample,
)


class Progress:
    """Wrap a protocol transition module as a first-class safety + fairness search model."""

    def __init__(self, module, pending, weak=(), strong=(), mutate=False, uid=0):
        self.module = module
        self.initial = module.State()
        self.outstanding = pending
        self.fairness = (tuple(weak), tuple(strong))
        self.mutate = mutate
        self.instance = (module.__name__, uid)

    def edges(self, state):
        for index, (action, target) in enumerate(self.module.edges(state, mutate=self.mutate)):
            yield Edge(index, action, target)

    def enabled_actions(self, state):
        return {action for action, _ in self.module.edges(state, mutate=self.mutate)}

    def pending(self, state, instance):
        return instance == self.instance and self.outstanding(state)

    def terminal(self, state):
        return not self.outstanding(state)

    def safe(self, state):
        return self.module.safe(state)


def replay_path(module, start, actions):
    state = start
    for expected in actions:
        transitions = list(module.edges(state))
        matches = [target for action, target in transitions if action == expected]
        if not matches:
            raise AssertionError(f"missing action {expected!r} from {state!r}")
        target = matches[0]
        module.check(state, expected, target)
        state = target
    return state


class ConcurrentCuts(unittest.TestCase):
    def test_progress_under_weak_and_strong_fairness(self):
        weak_cases = [
            Progress(
                pairing_reconfirm,
                lambda s: bool(s.committed and not s.reply),
                weak=("backfill", "recover"),
            ),
            Progress(
                pairing_reconfirm,
                lambda s: bool(s.recycled and s.committed and not s.reply),
                weak=("backfill", "recover"),
                uid=1,
            ),
            Progress(
                mls_join_compensation,
                lambda s: bool(s.terminal and not s.disposed),
                weak=("receipt",),
            ),
            Progress(
                agent_ceiling,
                lambda s: not s.winner,
                weak=("advance", "seal"),
            ),
            Progress(
                agent_ceiling,
                lambda s: bool(s.winner and not s.todo_closed),
                weak=("verify terminal", "close todo"),
                uid=1,
            ),
            Progress(
                handoff_inflight,
                lambda s: s.stage == "sealing",
                weak=("reconnect catchup", "expire", "settle revoked"),
                strong=("ready",),
            ),
            Progress(
                uaa_mls_race,
                lambda s: s.parent_revoked and not s.parent_known,
                weak=("observe parent",),
            ),
            Progress(
                uaa_mls_race,
                lambda s: s.root_revoked and not s.root_known,
                weak=("observe root",),
                uid=1,
            ),
            Progress(
                idempotency_and_ws_slots,
                lambda s: not s.cached,
                weak=("settle", "poll"),
            ),
            Progress(
                idempotency_and_ws_slots,
                lambda s: not s.mimi_slot,
                weak=(("mimi supplement", "E1"),),
                uid=1,
            ),
            Progress(
                rotation,
                lambda s: s.paused and not s.consumed,
                weak=("replace", "renew"),
            ),
        ]
        for model in weak_cases:
            with self.subTest(instance=model.instance):
                paths = explore(model.initial, model.module.edges, model.module.check)
                self.assertTrue(any(model.outstanding(s) for s in paths), "unreachable pending predicate")
                self.assertTrue(any(model.outstanding(s) and not model.outstanding(t)
                                    for s in paths for _, t in model.module.edges(s)), "no completion edge")
                self.assertEqual(search(model, model.instance), VERIFIED_NO_COUNTEREXAMPLE)
                unfair = Progress(model.module, model.outstanding, weak=(), strong=(), uid=model.instance[1])
                lasso = search(unfair, unfair.instance)
                self.assertIsInstance(lasso, FairLassoTrace)
                self.assertTrue(verify_counterexample(unfair, lasso))

        # Strong vs weak fairness on intermittent sync-disconnect / reconnect flapping in handoff_inflight:
        # "stop" is disabled while sync_paused is True, so weak fairness alone permits a flapping lasso,
        # whereas strong fairness on ("stop", "settle revoked") guarantees settlement.
        weak_only_flapping = Progress(
            handoff_inflight,
            lambda s: s.stage in ("active", "sealing"),
            weak=("reconnect catchup", "stop", "ready", "expire", "settle revoked"),
            strong=(),
            uid=2,
        )
        flapping_lasso = search(weak_only_flapping, weak_only_flapping.instance)
        self.assertIsInstance(flapping_lasso, FairLassoTrace)
        self.assertTrue(verify_counterexample(weak_only_flapping, flapping_lasso))

        strong_flapping = Progress(
            handoff_inflight,
            lambda s: s.stage in ("active", "sealing"),
            weak=("reconnect catchup", "ready", "expire", "settle revoked"),
            strong=("stop", "ready", "settle revoked"),
            uid=2,
        )
        self.assertEqual(search(strong_flapping, strong_flapping.instance), VERIFIED_NO_COUNTEREXAMPLE)

    def test_safety_mutants_yield_verified_finite_failure_traces(self):
        mutant_matrix = [
            (
                pairing_reconfirm,
                lambda s: bool(s.committed and not s.reply),
                (
                    True,
                    "rewrite unsorted algorithms",
                    "accept mismatched dual proofs",
                    "forget claim dedup",
                    "accept replaced qr approve",
                    "expired approver claims",
                    "uncommitted reconfirm",
                ),
            ),
            (
                mls_join_compensation,
                lambda s: bool(s.terminal and not s.disposed),
                (
                    True,
                    "accept stale g0",
                    "add after remove",
                    "double terminal",
                    "republish disposed kp",
                ),
            ),
            (
                agent_ceiling,
                lambda s: not s.winner,
                (
                    True,
                    "accept swapped request",
                    "downgrade missing attestation",
                    "double direct execute",
                    "premature settle",
                    "execute past ceiling",
                    "competing approve 200",
                    "late approve overwrites expired",
                    "leak unauthorized terminal",
                    "close todo without g1 readback",
                ),
            ),
            (
                uaa_mls_race,
                lambda s: s.parent_revoked and not s.parent_known,
                (
                    True,
                    "skip chain cap",
                    "skew extends expiry",
                    "welcome after revocation",
                ),
            ),
            (
                handoff_inflight,
                lambda s: s.stage == "sealing",
                (
                    True,
                    "skip import digest gate",
                    "keep paused buffer",
                    "timeout overrides revocation",
                    "ready after revocation",
                    "inclusive 120000 ready",
                ),
            ),
            (
                idempotency_and_ws_slots,
                lambda s: not s.cached,
                (
                    True,
                    "replace winner",
                    "expired slot",
                    "duplicate authentication",
                    "inherit replaced ws auth",
                    "cache dependency_missing",
                    "double mimi effect",
                    "overwrite mimi conflict",
                    "drop caller from idempotency key",
                    "drop operation from idempotency key",
                ),
            ),
            (
                rotation,
                lambda s: s.paused and not s.consumed,
                (
                    "skip approval",
                    "premature finality",
                    "unqualified depth",
                ),
            ),
        ]
        for module, pending, mutations in mutant_matrix:
            for mutation in mutations:
                with self.subTest(module=module.__name__, mutation=mutation):
                    model = Progress(module, pending, mutate=mutation)
                    trace = search(model, model.instance)
                    self.assertIsInstance(trace, FiniteFailureTrace)
                    self.assertEqual(trace.reason, "invariant")
                    self.assertTrue(verify_counterexample(model, trace))
                    with self.assertRaisesRegex(AssertionError, "counterexample"):
                        explore(module.State(), lambda s, m=mutation: module.edges(s, m), module.check)

    def test_reachable_contention_witnesses_for_all_seven_models(self):
        # 1. pairing_reconfirm: create dual proofs, claim c1, recycle 8-char code for Request 2,
        # reject old c1 with 404 (zero claim), claim Request 2 with fresh key, survive 3 crash points, reconfirm.
        p_paths = explore(pairing_reconfirm.State(), pairing_reconfirm.edges, pairing_reconfirm.check)
        recycled_ready = next(
            s for s in p_paths if s.recycled and s.dedup_c1 and not s.claimant and not s.committed
        )
        self.assertEqual(
            replay_path(
                pairing_reconfirm,
                pairing_reconfirm.State(),
                p_paths[recycled_ready]
                + (
                    ("late old claim 404", "c1"),
                    ("claim", "B", "c_B_2"),
                    ("approve", "B"),
                    "commit",
                    "after commit",
                    "temporarily unavailable",
                    "backfill",
                    "recover",
                    "reconfirm",
                ),
            ).reply,
            "B",
        )
        post_recycle_a = next(
            s for s in p_paths if s.recycled and s.dedup_c1 and s.reply == "A" and s.reconfirmed
        )
        self.assertEqual(replay_path(pairing_reconfirm, pairing_reconfirm.State(), p_paths[post_recycle_a]), post_recycle_a)
        self.assertEqual(
            {s.crash for s in p_paths if s.crash},
            {"before commit", "after commit", "before reply"},
        )

        # 2. mls_join_compensation: J1 reservation migrated G0 -> G1, J2 reentry preserved, stale G0 rejected,
        # G1 signs terminal disposal to C, and C disposes KeyPackage idempotently.
        m_paths = explore(mls_join_compensation.State(), mls_join_compensation.edges, mls_join_compensation.check)
        self.assertTrue(any(s.member == 2 and s.terminal == "superseded" and s.disposed for s in m_paths))
        m_add_race = next(
            s for s in m_paths if s.member == 2 and s.terminal == "Add" and s.handoff and s.disposed and s.disposed_by == "G1"
        )
        self.assertEqual(
            replay_path(
                mls_join_compensation,
                mls_join_compensation.State(),
                m_paths[m_add_race] + ("old authority", "republish"),
            ),
            m_add_race,
        )
        m_comp_handoff = next(
            s for s in m_paths if s.terminal == "Remove" and s.terminal_by == "G1" and s.disposed_by == "G1"
        )
        self.assertEqual(
            replay_path(mls_join_compensation, mls_join_compensation.State(), m_paths[m_comp_handoff]),
            m_comp_handoff,
        )

        # 3. agent_ceiling: direct non-request confirm + H-attested request-bound winner + G0 -> G1 readback
        # before closing todo + 4-intent terminal dispatch on both approved and closed_expired.
        a_paths = explore(agent_ceiling.State(), agent_ceiling.edges, agent_ceiling.check)
        a_race = next(
            s
            for s in a_paths
            if s.now == 3
            and s.winner == "A"
            and s.direct_confirmed
            and s.switched
            and s.verified_term == "G1"
            and s.todo_closed
        )
        self.assertEqual(
            replay_path(
                agent_ceiling,
                agent_ceiling.State(),
                a_paths[a_race]
                + ("read", "seal", "exact retry", ("reject competing approval", "B"), "unauthorized read"),
            ),
            a_race,
        )
        self.assertEqual(agent_ceiling.dispatch_terminal_intent(a_race, "read_exact")[:2], (200, "A"))
        self.assertEqual(agent_ceiling.dispatch_terminal_intent(a_race, "settle")[:2], (200, "A"))
        self.assertEqual(agent_ceiling.dispatch_terminal_intent(a_race, "approve", device="A")[:2], (200, "approved_A"))
        self.assertEqual(
            agent_ceiling.dispatch_terminal_intent(a_race, "approve", device="B")[:2],
            (409, "agent_request_already_approved"),
        )
        self.assertEqual(
            agent_ceiling.dispatch_terminal_intent(a_race, "read_exact", authorized=False)[:2],
            (403, "forbidden"),
        )
        a_expired = next(s for s in a_paths if s.winner == "closed_expired" and s.switched and s.todo_closed)
        self.assertEqual(
            replay_path(
                agent_ceiling,
                agent_ceiling.State(),
                a_paths[a_expired] + (("reject late approval", "B"),),
            ),
            a_expired,
        )
        self.assertEqual(
            agent_ceiling.dispatch_terminal_intent(a_expired, "approve", device="B")[:2],
            (409, "request_closed_expired"),
        )

        # 4. uaa_mls_race: dual-capped liveness (<25,000ms parent cert < 30,000ms window), concurrent depth=2
        # parent + root revocations observed by G blocking welcome while preserving historical replay.
        u_paths = explore(uaa_mls_race.State(), uaa_mls_race.edges, uaa_mls_race.check)
        self.assertIn("overlong chain attestation", dict(uaa_mls_race.edges(uaa_mls_race.State(now=25_000))))
        u_race = next(
            s for s in u_paths if s.parent_known and s.root_known and s.accepted and not s.welcome
        )
        self.assertEqual(
            replay_path(uaa_mls_race, uaa_mls_race.State(), u_paths[u_race] + ("replay accepted",)),
            u_race,
        )

        # 5. handoff_inflight: <120,000ms inherited stop deadline across G0 -> G1 handoff vs policy_revoked
        # precedence over 120,000ms timeout.
        h_paths = explore(handoff_inflight.State(), handoff_inflight.edges, handoff_inflight.check)
        paused = replay_path(handoff_inflight, handoff_inflight.State(), ("stop", "sync disconnect"))
        self.assertNotIn("ready", dict(handoff_inflight.edges(paused)))
        self.assertEqual(replay_path(handoff_inflight, paused, (("tick", 120000), "expire")).stage, "failed")
        h_ready = next(s for s in h_paths if s.transferred and s.stage == "ready" and s.now == 119_999)
        self.assertEqual(replay_path(handoff_inflight, handoff_inflight.State(), h_paths[h_ready]), h_ready)
        h_timeout = next(
            s
            for s in h_paths
            if s.transferred and s.stage == "failed" and s.reason == "media_source_unavailable" and s.now == 120_000
        )
        self.assertEqual(replay_path(handoff_inflight, handoff_inflight.State(), h_paths[h_timeout]), h_timeout)
        h_revoked_beats_timeout = next(
            s
            for s in h_paths
            if s.transferred
            and s.stop == 0
            and s.now == 120_000
            and s.revoked
            and s.stage == "failed"
            and s.reason == "policy_revoked"
        )
        self.assertEqual(
            replay_path(handoff_inflight, handoff_inflight.State(), h_paths[h_revoked_beats_timeout]),
            h_revoked_beats_timeout,
        )

        # 6. idempotency_and_ws_slots: MIMI 2-layer retry identity (409 dependency_missing non-occupying,
        # dual valid supplements linearizing to 1 effect, cross-caller & cross-operation isolation) + WS slots.
        i_paths = explore(
            idempotency_and_ws_slots.State(),
            idempotency_and_ws_slots.edges,
            idempotency_and_ws_slots.check,
        )
        self.assertEqual({s.winner for s in i_paths}, {"", "A", "B"})
        self.assertEqual({s.mimi_slot for s in i_paths}, {"", "E1", "E2"})
        i_race = next(
            s
            for s, path in i_paths.items()
            if s.cached == "cleanup"
            and s.slots == ("1008", "1008")
            and s.ws_replaced
            and s.mimi_effects == 1
            and s.mimi_isolated
            and "mimi cross caller" in path
        )
        self.assertEqual(
            replay_path(
                idempotency_and_ws_slots,
                idempotency_and_ws_slots.State(),
                ("mimi missing evidence 409",)
                + i_paths[i_race]
                + (("mimi supplement", "E2"), "mimi conflict 409"),
            ),
            i_race,
        )
        s_pre_isolated = next(s for s in i_paths if s.mimi_effects == 1 and not s.mimi_isolated)
        self.assertTrue(
            replay_path(
                idempotency_and_ws_slots,
                idempotency_and_ws_slots.State(),
                i_paths[s_pre_isolated] + ("mimi cross operation",),
            ).mimi_isolated
        )
        self.assertTrue(any(s.cached == "cleanup" and s.slots == ("1002", "1008") for s in i_paths))

        # 7. rotation: 4 irreversible steps across 2 renewals, 2 erasure objects, and replace vs renew boundary.
        r_paths = rotation.run()
        r_complete = next(s for s in r_paths if s.prefix == 4 and len(s.consumed) == 2)
        self.assertEqual(replay_path(rotation, rotation.State(), r_paths[r_complete]), r_complete)
        for prefix in range(4):
            paused = next(s for s in r_paths if s.paused and s.prefix == prefix and not s.consumed)
            action = "renew" if prefix else "replace"
            self.assertIn(action, dict(rotation.edges(paused)))
            with self.assertRaises(AssertionError):
                rotation.check(paused, action, paused._replace(paused=False))

        for paths in (p_paths, m_paths, a_paths, u_paths, h_paths, i_paths, r_paths):
            self.assertLess(len(paths), 2000)

    def test_atomicity_and_disconnection_mutants(self):
        for module, mutant in ((uaa_mls_race, "split welcome"),
                               (mls_join_compensation, "forget supersession"),
                               (handoff_inflight, "ready while paused")):
            with self.subTest(mutant=mutant), self.assertRaisesRegex(AssertionError, "counterexample"):
                explore(module.State(), lambda s: module.edges(s, mutant), module.check)

    def test_persisted_handoff_requires_both_authority_sets(self):
        model = handoff_inflight
        source = (("c1", "c2"), ("signer",), ("nonce",))
        self.assertTrue(model.import_matches(source, source))
        for index, mutation in [(1, "lose signer"), (2, "lose nonce")]:
            with self.subTest(mutation=mutation):
                persisted = list(source)
                persisted[index] = ()
                self.assertFalse(model.import_matches(source, persisted))
                paths = explore(model.State(), lambda s, m=mutation: model.edges(s, m), model.check)
                self.assertFalse(any(s.transferred for s in paths))
                self.assertIn("reject incomplete import", dict(model.edges(model.State(), mutation)))
