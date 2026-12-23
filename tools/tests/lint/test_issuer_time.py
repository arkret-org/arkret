"""Verify the issuer-clock and locked admission rules against the session budget model."""

import unittest

from tools.artifact_lint.session_budget import and3, interval, issuer_clock, verdict


def at(ms):
    minutes, rest = divmod(ms, 60000)
    seconds, fraction = divmod(rest, 1000)
    return f"2026-12-23T00:{minutes:02}:{seconds:02}.{fraction:03}Z"


def bound(start, elapsed, age=0, ppm=0, uncertainty=0):
    return at(start), elapsed, age, ppm, uncertainty


def check(clock, limit=10000):
    return interval(at(100000), limit, clock)


def active_scopes(at_ms, paths, *, parent=None, denied=False):
    clock = issuer_clock(synchronized=(at(at_ms), 0))
    context = {'authentication_active': True, 'authorization_source_active': True}
    granted = set()
    for scope, alternatives in paths.items():
        for budgets in alternatives:
            caps = budgets if parent is None else [*budgets, parent]
            result = and3(check(clock, cap) for cap in caps)
            if not denied and verdict(result, 'allow', context) == 'Allowed':
                granted.add(scope)
    return granted


class IssuerTimeTests(unittest.TestCase):
    def test_single_source_and_intersection(self):
        direct = (at(109250), 250)
        self.assertEqual(check(issuer_clock(sample=bound(109000, 500))), 'match')
        self.assertEqual(check(issuer_clock(synchronized=direct)), 'match')
        self.assertEqual(check(issuer_clock(sample=bound(108000, 3000), synchronized=direct)), 'match')
        self.assertEqual(check(issuer_clock(sample=bound(112000, 0))), 'no_match')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 500), synchronized=(at(110000), 1))), 'unknown')
        self.assertEqual(check(issuer_clock(), 81000), 'unknown')

    def test_boundary_contact_drift_and_cached_elapsed_time(self):
        for elapsed in (1000, 2000):
            self.assertEqual(check(issuer_clock(sample=bound(109000, elapsed))), 'unknown')
        self.assertEqual(check(issuer_clock(synchronized=(at(102000), 3000))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 999, ppm=1))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 0, age=1000))), 'no_match')
        self.assertEqual(check(issuer_clock(sample=bound(109000, 0, uncertainty=1000))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(109000, -1))), 'unknown')
        self.assertEqual(check(issuer_clock(sample=bound(100000, 0)), 0), 'no_match')

    def test_independent_paths_and_scopes(self):
        paths = {'read': [[10000], [30000]], 'write': [[10000, 30000]]}
        self.assertEqual(active_scopes(109999, paths), {'read', 'write'})
        self.assertEqual(active_scopes(111000, paths), {'read'})
        self.assertEqual(active_scopes(111000, paths, parent=10000), set())
        self.assertEqual(active_scopes(111000, paths, denied=True), set())
        self.assertEqual(active_scopes(111000, {'zero': [[0]], 'free': [[]]}), {'free'})

    def test_lock_crossing_rolls_back_before_refresh(self):
        paths = {'write': [[10000]]}
        original = {'old'}
        prepared = active_scopes(109900, paths)
        self.assertEqual(prepared, {'write'})
        for acquired, expected in [(109999, {'new'}), (110000, {'old'}), (110100, {'old'})]:
            ledger = original.copy()
            if acquired < 110000 and active_scopes(acquired, paths) == prepared:
                ledger.remove('old')
                ledger.add('new')
            self.assertEqual(ledger, expected)
