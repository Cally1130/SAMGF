"""Run the test suite and the CLI deliverable checks, and preserve the results.

Writes, under framework/test-results/:
  test-results.json   one entry per test: id, deliverable, outcome, duration
  test-results.txt    the verbose unittest log, CLI check output and run environment

Usage (with the framework installed):
  python scripts/record_test_results.py   (from the framework/ folder)
"""
from __future__ import annotations

import io
import json
import os
import platform
import subprocess
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test-results"

# Test class -> deliverable it verifies (see docs/TEST_EVIDENCE.md)
CLASS_DELIVERABLE = {
    "A1RoleModel": "A1", "A1Enforcement": "A1", "A2Audit": "A2", "A3Anomalies": "A3",
    "B1ReleaseGate": "B1", "B2Drift": "B2", "B3GovernedAI": "B3", "B3GovernedAIReview": "B3", "B3GovernedAIRefactor": "B3",
    "B3RefactoringMetrics": "B3",
    "D1VulnerabilityBacklog": "D1", "C1WorkflowVisibility": "C1", "C1Workflow": "C1",
    "D1Inventory": "D1", "A1FieldAccess": "A1", "OpsTriage": "core",
    "A1ServiceAccountScope": "A1", "A1TrustedProvisioning": "A1", "D1MigrationExecution": "D1",
}
# Core tests in test_governance.py -> deliverable (or "core" for supporting modules)
CORE_DELIVERABLE = {
    "test_audit_coverage": "A2", "test_rejected_access_audited": "A2",
    "test_cross_dept_denied_even_with_valid_sso": "A1", "test_editor_write": "A1", "test_inactive_denied": "A1",
    "test_missing_record_fail_closed": "A1", "test_no_role_denied": "A1", "test_other_tenant_denied": "A1",
    "test_read_authorized": "A1", "test_reader_cannot_write": "A1", "test_revoked_role": "A1",
    "test_lifecycle_deactivate": "A1", "test_lifecycle_no_future_event_application": "A1",
    "test_lifecycle_older_event_cannot_override_newer_status": "A1", "test_lifecycle_untrusted_source": "A1",
    "test_merge_plan_keeps_dept_roles_but_no_auto_grants": "D1",
    "test_merge_rejects_ambiguous_missing_identity": "D1",
    "test_release_requires_approval_and_scan": "B1",
    "test_review_flags_missing_authz": "B3",
    "test_operations_route": "core",
}
CLI_CHECKS = [
    ("A1 policy-as-code tests", ["policy", "test"]),
    ("A1 policy validation", ["policy", "validate"]),
    ("B1 release gate on the example manifest", ["gate", "examples/release-manifest.json"]),
    ("B3 governed AI review (offline reviewer, no AI service)",
     ["ai-review", "examples/vulnerable_endpoint.py", "--change", "CHG-2041"]),
    ("B3 governed AI refactoring proposal (offline reviewer, no AI service)",
     ["ai-refactor", "examples/vulnerable_endpoint.py", "--change", "CHG-2041"]),
    ("C1 workflow template validation (document-approval)", ["workflow"]),
    ("Operations triage on the example log (redacted, severity-ordered)", ["triage", "examples/operations.log"]),
]


def _deliverable(test: unittest.TestCase) -> str:
    cls = type(test).__name__
    return CLASS_DELIVERABLE.get(cls) or CORE_DELIVERABLE.get(test._testMethodName, "unmapped")


class _Recorder(unittest.TextTestResult):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.records, self._t0 = [], {}

    def startTest(self, test):
        self._t0[test.id()] = time.perf_counter()
        super().startTest(test)

    def _add(self, test, outcome, detail=""):
        self.records.append({"id": test.id(), "deliverable": _deliverable(test), "outcome": outcome,
                             "seconds": round(time.perf_counter() - self._t0.get(test.id(), time.perf_counter()), 4),
                             "detail": detail})

    def addSuccess(self, test):
        super().addSuccess(test); self._add(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err); self._add(test, "fail", self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err); self._add(test, "error", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason); self._add(test, "skip", reason)


def _git(*args) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def main() -> int:
    os.chdir(ROOT)  # CLI checks use paths relative to framework/
    OUT.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    log = io.StringIO()
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests"))
    runner = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=_Recorder)
    result = runner.run(suite)

    import samgf
    from samgf.cli import main as cli_main
    cli = []
    for label, argv in CLI_CHECKS:
        buf, old = io.StringIO(), sys.stdout
        sys.stdout = buf
        try:
            code = cli_main(argv)
        except SystemExit as exc:
            code = exc.code
        finally:
            sys.stdout = old
        cli.append({"check": label, "command": "samgf " + " ".join(argv), "exit_code": code or 0,
                    "outcome": "pass" if not code else "fail", "output": buf.getvalue().strip()})

    dirty = _git("status", "--porcelain")
    env = {"run_at_utc": started, "python": platform.python_version(), "platform": platform.platform(),
           "framework_version": samgf.__version__, "git_commit": _git("rev-parse", "--short", "HEAD"),
           "uncommitted_changes": bool(dirty and dirty != "unavailable"),
           "data": "synthetic only; no real patient, employee or institutional data"}
    by_deliv: dict[str, dict] = {}
    for r in result.records:
        d = by_deliv.setdefault(r["deliverable"], {"tests": 0, "passed": 0})
        d["tests"] += 1
        d["passed"] += r["outcome"] == "pass"
    summary = {"tests_run": result.testsRun, "passed": sum(r["outcome"] == "pass" for r in result.records),
               "failed": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped),
               "cli_checks_passed": sum(c["outcome"] == "pass" for c in cli), "cli_checks": len(cli),
               "by_deliverable": dict(sorted(by_deliv.items()))}
    data = {"environment": env, "summary": summary, "tests": result.records, "cli_checks": cli}
    (OUT / "test-results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    lines = ["SAMGF test results", "=" * 17] + [f"{k}: {v}" for k, v in env.items()] + ["",
             "Summary", "-------", json.dumps(summary, indent=2), "", "Unit tests (verbose log)",
             "------------------------", log.getvalue().rstrip(), "", "CLI deliverable checks",
             "----------------------"]
    for c in cli:
        lines += [f"[{c['outcome'].upper()}] {c['check']}: {c['command']} (exit {c['exit_code']})", c["output"], ""]
    (OUT / "test-results.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok = result.wasSuccessful() and all(c["outcome"] == "pass" for c in cli)
    print(json.dumps({"ok": ok, **summary, "written": [str(OUT / "test-results.json"),
                                                         str(OUT / "test-results.txt")]}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
