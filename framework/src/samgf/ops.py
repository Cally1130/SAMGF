"""Operations triage: deterministic incident routing and short, redacted incident summaries for human operators.

Supporting module (not a numbered Years 1-2 deliverable). It is a simple, rule-based form of the operational
diagnosis approach in the endeavor: incidents are summarized for a person, protected data and secrets are removed
before a summary is written, incidents are ordered by severity and routed to an owning queue, and every incident
needs human review. Nothing is remediated automatically. It contains no AI and makes no external calls.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict, dataclass

from .aigov import redact

MAX_SUMMARY = 160
_BEARER = re.compile(r"(?i)\bbearer\s+[^\s]+")
# category -> (severity, owning queue); higher severity is handled first
CATEGORIES = {
    "access": (3, "access-governance"),
    "identity": (3, "identity-operations"),
    "availability": (2, "operations"),
    "general": (1, "application-developers"),
}
_RULES = [  # first match wins
    ("access", re.compile(r"\b403\b|authoriz|access denied|permission denied", re.I)),
    ("identity", re.compile(r"identity|directory sync|lifecycle", re.I)),
    ("availability", re.compile(r"\b50[234]\b|timeout|timed out|unavailable", re.I)),
    ("general", re.compile(r"\berror\b|exception|failed", re.I)),
]


def triage(event):
    """Route one structured event to a queue (used by the CLI demo)."""
    if event.get("kind") == "authorization_denied":
        return {"queue": "access-governance", "priority": "medium", "human_review": True}
    if event.get("kind") == "identity_sync_failed":
        return {"queue": "identity-operations", "priority": "high", "human_review": True}
    return {"queue": "general-operations", "priority": "normal", "human_review": True}


@dataclass(frozen=True)
class Incident:
    line: int                 # 1-based line number in the log
    category: str
    severity: int
    queue: str
    summary: str              # redacted and shortened; the raw line is never kept
    redactions: int
    human_review: bool = True
    remediation: str = "requires_human_approval"


def summarize(line: str, limit: int = MAX_SUMMARY) -> tuple:
    """Redact protected data and secrets (B3 screening, plus bearer tokens), then shorten. Returns (text, count)."""
    clean, findings = redact(line.strip())
    clean, bearer = _BEARER.subn("Bearer [REDACTED:token]", clean)
    if len(clean) > limit:
        clean = clean[:limit - 3].rstrip() + "..."
    return clean, len(findings) + bearer


def triage_log(lines, limit: int = MAX_SUMMARY) -> list:
    """Classify log lines into incidents, most severe first (ties keep log order). Lines matching no rule are
    not incidents."""
    out = []
    for n, line in enumerate(lines, 1):
        category = next((c for c, rx in _RULES if rx.search(line)), None)
        if category is None:
            continue
        severity, queue = CATEGORIES[category]
        summary, redactions = summarize(line, limit)
        out.append(Incident(n, category, severity, queue, summary, redactions))
    return sorted(out, key=lambda i: (-i.severity, i.line))


def incident_report(lines, limit: int = MAX_SUMMARY) -> dict:
    """Summary for a human operator: counts by category and queue, redactions made, and the incidents."""
    incidents = triage_log(lines, limit)
    return {"incidents": len(incidents), "by_category": dict(Counter(i.category for i in incidents)),
            "by_queue": dict(Counter(i.queue for i in incidents)),
            "redactions": sum(i.redactions for i in incidents), "all_need_human_review": True,
            "automatic_remediation": False, "items": [asdict(i) for i in incidents]}
