"""Deliverable B3 (tooling): governed use of AI coding and code-review tools.

Three controls, matching the guidelines in docs/B3_GOVERNED_AI_DEVELOPMENT.md:
1. screen prompts and code context for protected data and secrets before they
   leave the developer's machine, and redact what is found;
2. allow a model only for data at or below the protection level it is approved for;
3. treat AI output as advisory: an AI-assisted change needs recorded human review
   by someone other than its author (enforced again by the B1 release gate).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Detectors are deliberately conservative pattern checks. They reduce, not eliminate, exposure.
DETECTORS = {
    "us_ssn": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "us_phone": re.compile(r"\b(?:\+1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b"),
    "record_number": re.compile(r"\b(?:MRN|student[_ ]?id|employee[_ ]?id)\s*[:=#]?\s*\d{5,}\b", re.I),
    "date_of_birth": re.compile(r"\b(?:dob|date of birth)\s*[:=]?\s*\d{1,4}[-/]\d{1,2}[-/]\d{1,4}\b", re.I),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "credential_assignment": re.compile(r"\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{6,}['\"]", re.I),
    "card_number": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
}


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 16:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def screen(text: str) -> list:
    """Return findings [{type, start, end}] for protected data or secrets in ``text``."""
    found = []
    for kind, rx in DETECTORS.items():
        for m in rx.finditer(text):
            if kind == "card_number" and not _luhn(m.group()):
                continue
            found.append({"type": kind, "start": m.start(), "end": m.end()})
    found.sort(key=lambda f: (f["start"], -f["end"]))
    merged = []
    for f in found:  # drop spans contained in an earlier span
        if merged and f["start"] < merged[-1]["end"]:
            continue
        merged.append(f)
    return merged


def redact(text: str) -> tuple:
    findings = screen(text)
    out, pos = [], 0
    for f in findings:
        out.append(text[pos:f["start"]])
        out.append(f"[REDACTED:{f['type']}]")
        pos = f["end"]
    out.append(text[pos:])
    return "".join(out), findings


@dataclass(frozen=True)
class ApprovedModel:
    name: str
    max_data_level: int  # highest protection level (1..4) this model is approved to receive
    hosting: str         # e.g. "local", "institution-contracted", "public"


class ModelRegistry:
    def __init__(self, models):
        self.models = {m.name: m for m in models}

    def authorize(self, model_name: str, data_level: int) -> dict:
        m = self.models.get(model_name)
        if m is None:
            return {"allowed": False, "reason": "model_not_approved"}
        if data_level > m.max_data_level:
            return {"allowed": False, "reason": "data_level_exceeds_model_approval"}
        return {"allowed": True, "reason": "approved"}


def prepare_prompt(text: str, model_name: str, data_level: int, registry: ModelRegistry) -> dict:
    """Gate an outgoing prompt: model approval first, then screening and redaction."""
    auth = registry.authorize(model_name, data_level)
    if not auth["allowed"]:
        return {"send": False, "reason": auth["reason"], "prompt": None, "findings": []}
    clean, findings = redact(text)
    return {"send": True, "reason": "redacted" if findings else "clean", "prompt": clean, "findings": findings}


def review_requirement(change: dict) -> dict:
    """An AI-assisted change is mergeable only with human review by someone other than its author."""
    if not change.get("ai_assisted"):
        return {"mergeable": bool(change.get("reviewers")), "reason": "standard_review"}
    reviewers = [r for r in change.get("reviewers", []) if r and r != change.get("author")]
    return {"mergeable": bool(reviewers), "reason": "human_review_recorded" if reviewers else "human_review_required"}
