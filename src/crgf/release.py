"""Fail-closed release evidence checker (does not execute a security scanner)."""
REQUIRED = {"unit_tests", "authorization_negative_tests", "static_analysis", "security_scan", "human_approval"}

def release_decision(evidence: dict):
    missing = sorted(k for k in REQUIRED if evidence.get(k) is not True)
    return {"approved": not missing, "missing_or_failed": missing}
