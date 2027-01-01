"""Run the complete release suite with audited modules in independent processes."""

from __future__ import annotations

import argparse
import io
import multiprocessing
import os
import sys
import tempfile
import time
import unittest
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

# Keep module fixtures together. Unclassified modules, generators and tests
# launching subprocesses run serially after all workers have exited.
COLLABORATION = "tools.tests.contracts.test_collaboration_and_object_contracts"
PARALLEL_MODULES = (
    COLLABORATION,
    "tools.tests.lint.test_naming_and_lexical_contracts",
    "tools.tests.contracts.test_agent_authority_and_runtime_contracts",
    "tools.tests.contracts.test_crypto_and_proof_contracts",
    "tools.tests.contracts.test_federation_and_replication_contracts",
    "tools.tests.lint.test_registry_and_foundation_lint",
    "tools.tests.contracts.test_identity_and_recovery_contracts",
    "tools.tests.lint.test_proof_and_state_projection_lint",
    "tools.tests.contracts.test_capability_and_governance_contracts",
    "tools.tests.lint.test_contract_closure_and_formal_gates",
    "tools.tests.contracts.test_endpoint_auth",
    "tools.tests.lint.test_schema_and_wire_closure_lint",
    "tools.tests.lint.test_prose_and_section_identity_lint",
    "tools.tests.lint.test_mls_and_collaboration_lint",
    "tools.tests.contracts.test_media_and_blob_contracts",
    "tools.tests.lint.test_identity_and_session_lint",
    "tools.tests.contracts.test_mls_and_keypackage_contracts",
    "tools.tests.lint.test_http_and_operation_binding_lint",
    "tools.tests.contracts.test_http_admission_and_continuation",
    "tools.tests.contracts.test_direct_conversation_signal_contracts",
    "tools.tests.contracts.test_direct_conversation_contracts",
    "tools.tests.contracts.test_problem_dispatch",
    "tools.tests.contracts.test_event_acceptance",
    "tools.tests.contracts.test_applet_and_mimi_contracts",
)


def _protect_workspace():
    """Fail a parallel test before it changes shared inputs or launches a writer."""
    temp = Path(tempfile.gettempdir()).resolve()
    checkout = Path.cwd().resolve()

    def audit(event, args):
        if event == "open":
            if not args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                return
        elif event in ("subprocess.Popen", "os.system"):
            raise RuntimeError("tests launching commands must run serially")
        elif event not in ("os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.link", "os.symlink", "os.chmod"):
            return
        if event in ("os.rename", "os.link"):
            targets = ((args[0], args[2]), (args[1], args[3]))
        elif event == "os.symlink":
            targets = ((args[1], args[2]),)
        else:
            targets = ((args[0], -1 if event == "open" else args[-1]),)
        for path, directory in targets:
            if isinstance(path, int):
                continue
            target = Path(os.fsdecode(path))
            # POSIX temporary tree cleanup unlinks names relative to a directory descriptor.
            if not target.is_absolute() and isinstance(directory, int) and directory >= 0:
                target = Path("/proc/self/fd") / str(directory) / target
            target = target.resolve()
            if not target.is_relative_to(temp) or (
                checkout.is_relative_to(temp) and target.is_relative_to(checkout)
            ):
                raise RuntimeError(f"parallel test attempted to modify shared path {path!r}")

    sys.addaudithook(audit)


def _cases(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _cases(test)
        else:
            yield test


class _Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.executed = []
        self.passed = 0

    def addSuccess(self, test):
        self.passed += 1
        super().addSuccess(test)

    def startTest(self, test):
        self.executed.append(test.id())
        super().startTest(test)


def _run(suite):
    stream = io.StringIO()
    with redirect_stdout(stream), redirect_stderr(stream):
        result = unittest.TextTestRunner(stream=stream, resultclass=_Result, verbosity=0).run(suite)
    for case, reason in result.skipped:
        print(f"Unapproved skip: {case.id()}: {reason}", file=stream)
    counts = Counter(
        passed=result.passed, skipped=len(result.skipped), expected_failures=len(result.expectedFailures),
        failures=len(result.failures), errors=len(result.errors), unexpected_successes=len(result.unexpectedSuccesses),
    )
    return result.wasSuccessful() and not result.skipped, result.executed, counts, stream.getvalue()


def _serial_fixture(case):
    # The clean-rebuild fixture launches a subprocess in its own checkout.
    cls = type(case)
    return cls.__module__ == COLLABORATION and cls.__name__ == "GovernanceTests"


def _run_module(name):
    suite = unittest.defaultTestLoader.loadTestsFromName(name)
    if name == COLLABORATION:
        suite = unittest.TestSuite(case for case in _cases(suite) if not _serial_fixture(case))
    return _run(suite)


def schedule(modules, requested, *, isolated, collaboration_fixture):
    """Only split the rebuild class when the whole module has no shared fixture."""
    if requested == 1:
        return 1, [], "serial requested"
    if not isolated:
        return 1, [], "directory descriptor auditing unavailable"
    parallel = [
        name for name in PARALLEL_MODULES if name in modules
        and not (name == COLLABORATION and collaboration_fixture)
    ]
    if not parallel:
        return 1, [], "no eligible modules"
    return min(requested, len(parallel)), parallel, "audited modules"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    jobs = parser.parse_args(argv).jobs
    if jobs < 1:
        parser.error("--jobs must be positive")
    started = time.perf_counter()
    loader = unittest.TestLoader()
    discovered = loader.discover("tools/tests", pattern="test_*.py", top_level_dir=".")
    if loader.errors:
        print("Discovery failed:", *loader.errors, sep="\n")
        return 1
    cases = list(_cases(discovered))
    expected = Counter(case.id() for case in cases)
    modules = {type(case).__module__ for case in cases}
    fixture = COLLABORATION in modules and any(
        hasattr(sys.modules[COLLABORATION], hook) for hook in ("setUpModule", "tearDownModule", "load_tests")
    )
    workers, parallel, reason = schedule(
        modules, jobs, isolated=os.name != "posix" or Path("/proc/self/fd").is_dir(),
        collaboration_fixture=fixture,
    )
    print(f"Workers requested={jobs} effective={workers} ({reason})")
    results = []
    if parallel:
        with ProcessPoolExecutor(
            max_workers=workers, mp_context=multiprocessing.get_context("spawn"), initializer=_protect_workspace,
        ) as pool:
            results.extend(zip(parallel, pool.map(_run_module, parallel)))
    serial = [case for case in cases if type(case).__module__ not in parallel or _serial_fixture(case)]
    if serial:
        results.append(("serial", _run(unittest.TestSuite(serial))))
    actual = Counter()
    passed = bool(expected)
    totals = Counter()
    for group, (ok, executed, counts, output) in results:
        print(f"=== {group} ({len(executed)} tests) ===")
        print(output, end="")
        totals.update(counts)
        actual.update(executed)
        passed &= ok
    print("Results:", " ".join(f"{kind}={count}" for kind, count in totals.items()))
    if not totals["passed"]:
        print("No passing tests")
        passed = False
    if actual != expected:
        print(f"Test inventory mismatch: missing={expected - actual}, extra={actual - expected}")
        passed = False
    print(f"Ran {sum(actual.values())} tests in {time.perf_counter() - started:.3f}s")
    print("OK" if passed else "FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
