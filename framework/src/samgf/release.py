"""Deliverable B1: governance-aware release gate (the checkpoint at the end of the CI/CD template).

The pipeline template in ``templates/ci/`` runs the actual tools (tests, static
analysis, dependency and secret scanning, SBOM generation, artifact signing) and
writes their results into a release manifest. This module evaluates that
manifest and fails closed. It does not execute scanners itself and does not
verify cryptographic signatures; it checks that the evidence exists, is
consistent, and that the required humans approved.
"""
from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path

REQUIRED = {"unit_tests", "authorization_negative_tests", "static_analysis", "security_scan", "human_approval"}

# Changes to these paths alter access-control or audit behavior and need a security approval.
PROTECTED_PATHS = ("*policies/*", "*policy*.py", "*rolemodel*.py", "*audit*.py", "*schemas/*")
TICKET_PATTERN = re.compile(r"^[A-Z][A-Z0-9]+-\d+$")
GATES = ("unit_tests", "authorization_negative_tests", "static_analysis", "dependency_scan", "secret_scan")


def release_decision(evidence: dict):
    """Original minimal check: every required evidence flag must be True."""
    missing = sorted(k for k in REQUIRED if evidence.get(k) is not True)
    return {"approved": not missing, "missing_or_failed": missing}


def _gate_ok(value) -> bool:
    if isinstance(value, dict):
        return value.get("status") == "pass" and int(value.get("critical", 0)) == 0 and int(value.get("findings", 0)) == 0
    return value == "pass"


def evaluate_release(manifest: dict, model=None, artifact_path: str | None = None, ai_usage=None) -> dict:
    """Evaluate a release manifest. Returns {"approved": bool, "failures": [...], "checks": {...}}.

    ``ai_usage``: AI reviews recorded for this change (``aireview.ai_usage_for_change``, or the
    ``ai-usage.json`` the CI template writes). Recorded AI use makes the change AI-assisted whether
    or not the manifest declares it."""
    from .rolemodel import RoleModel
    model = model or RoleModel.reference()
    failures, checks = [], {}

    gates = manifest.get("gates", {})
    for g in GATES:
        ok = _gate_ok(gates.get(g))
        checks[f"gate:{g}"] = ok
        if not ok:
            failures.append(f"gate '{g}' missing, failed, or has critical findings")

    checks["sbom"] = bool(manifest.get("sbom"))
    if not checks["sbom"]:
        failures.append("software bill of materials missing")

    art = manifest.get("artifact", {})
    checks["artifact_digest"] = bool(re.fullmatch(r"[0-9a-f]{64}", str(art.get("sha256", ""))))
    if not checks["artifact_digest"]:
        failures.append("artifact sha256 digest missing or malformed")
    elif artifact_path:
        actual = hashlib.sha256(Path(artifact_path).read_bytes()).hexdigest()
        checks["artifact_matches"] = actual == art["sha256"]
        if not checks["artifact_matches"]:
            failures.append("artifact on disk does not match the recorded digest")
    checks["artifact_signed"] = bool(art.get("signature"))
    if not checks["artifact_signed"]:
        failures.append("artifact signature missing (verify it with the signing tool, e.g. cosign)")

    checks["change_record"] = bool(TICKET_PATTERN.match(str(manifest.get("ticket", ""))))
    if not checks["change_record"]:
        failures.append("change record (ticket id) missing or malformed")

    author = manifest.get("author", "")
    approvals = [a for a in manifest.get("approvals", []) if a.get("by") and a.get("by") != author]
    if len(approvals) < len(manifest.get("approvals", [])):
        failures.append("the author approved their own release (separation of duties SOD-2)")

    def has(permission):
        return any(permission in model.role_permissions(a.get("role", "")) for a in approvals)

    checks["release_approval"] = has("release:approve")
    if not checks["release_approval"]:
        failures.append("no independent release approval")

    changed = manifest.get("changed_files", [])
    touches_protected = [f for f in changed if any(fnmatch.fnmatch(f, p) for p in PROTECTED_PATHS)]
    checks["protected_paths_changed"] = touches_protected
    if touches_protected and not has("security:approve"):
        failures.append("access-control or audit logic changed without a security approval")

    usage = list(ai_usage or [])
    checks["ai_usage_recorded"] = len(usage)
    if usage and not manifest.get("ai_assisted"):
        failures.append("AI use is recorded in the audit trail for this change but the manifest does not declare it")
    if any(u.get("change_id") != manifest.get("ticket") for u in usage):
        failures.append("an AI usage record belongs to a different change")
    if manifest.get("ai_assisted") or usage:
        assisted = {author} | {u.get("on_behalf_of") for u in usage}
        independent = [a for a in approvals if a.get("by") not in assisted]
        checks["ai_human_review"] = bool(independent)
        if not independent:
            failures.append("AI-assisted change has no human review by someone other than the author "
                            "or the developer who used the AI tool")

    return {"release": manifest.get("release"), "approved": not failures, "failures": failures, "checks": checks}
