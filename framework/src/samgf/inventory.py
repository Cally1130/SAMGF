"""Deliverable D1 (tooling): inventories that make legacy modernization measurable.

* ``scan_permission_logic`` finds applications that still implement their own
  role checks instead of calling the central policy (roadmap target 1).
* ``dependency_footprint`` counts legacy or unsupported dependencies against a
  lifecycle catalog (roadmap target 8).
* ``vulnerability_backlog`` counts the known, unresolved vulnerabilities in an
  application's dependencies from a dependency-scan report (the pip-audit JSON the
  B1 pipeline template produces), for the roadmap's "measurable decrease in known
  vulnerability backlog".

The first two are pattern-based heuristics for planning and before/after measurement;
they do not prove the absence of local authorization logic.
"""
from __future__ import annotations

import re
from pathlib import Path

LOCAL_CHECKS = [
    re.compile(r"\brole\s*==\s*['\"]"),
    re.compile(r"['\"]\w+['\"]\s+in\s+\w+(?:\.\w+)*\.roles\b"),
    re.compile(r"\bhas_role\s*\("),
    re.compile(r"\bisUserInRole\s*\("),
    re.compile(r"@PreAuthorize\s*\("),
    re.compile(r"\bis_admin\b"),
]
CENTRAL_CALLS = [
    re.compile(r"\bpolicy\.evaluate\s*\("),
    re.compile(r"\bGovernanceService\b"),
    re.compile(r"\bcentral_authorize\s*\("),
]
SOURCE_SUFFIXES = {".py", ".java", ".js", ".ts", ".cs", ".php", ".rb"}


def scan_permission_logic(root) -> dict:
    """Treat each top-level directory under ``root`` as one application."""
    root = Path(root)
    apps = {}
    for app_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        local, central, files = 0, 0, []
        for f in sorted(app_dir.rglob("*")):
            if f.suffix not in SOURCE_SUFFIXES or not f.is_file():
                continue
            text = f.read_text(encoding="utf-8", errors="ignore")
            n_local = sum(len(rx.findall(text)) for rx in LOCAL_CHECKS)
            n_central = sum(len(rx.findall(text)) for rx in CENTRAL_CALLS)
            local, central = local + n_local, central + n_central
            if n_local:
                files.append(str(f.relative_to(root)))
        apps[app_dir.name] = {"local_checks": local, "central_calls": central,
                              "separate_permission_logic": local > 0, "files_with_local_checks": files}
    separate = [a for a, v in apps.items() if v["separate_permission_logic"]]
    return {"applications": apps, "with_separate_permission_logic": separate,
            "count": len(separate), "total": len(apps)}


def parse_requirements(text: str) -> list:
    deps = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*(?:==\s*([\w.\-]+))?", line)
        if m:
            deps.append((m.group(1).lower(), m.group(2) or ""))
    return deps


def dependency_footprint(requirements_text: str, catalog: dict) -> dict:
    """catalog: {name: {"status": "supported"|"legacy"|"unsupported", "min_supported": "x.y"}}"""
    def version_tuple(v):
        return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)

    legacy = []
    deps = parse_requirements(requirements_text)
    for name, version in deps:
        entry = catalog.get(name)
        if entry is None:
            continue
        if entry.get("status") in ("legacy", "unsupported"):
            legacy.append({"name": name, "version": version, "reason": entry["status"]})
        elif entry.get("min_supported") and version and version_tuple(version) < version_tuple(entry["min_supported"]):
            legacy.append({"name": name, "version": version, "reason": f"below supported {entry['min_supported']}"})
    return {"dependencies": len(deps), "legacy_or_unsupported": legacy, "count": len(legacy)}


def vulnerability_backlog(report) -> dict:
    """Known, unresolved vulnerabilities in one application's dependencies.

    ``report`` is a dependency-scan report in pip-audit's JSON format, either
    ``{"dependencies": [{"name", "version", "vulns": [{"id", "fix_versions", ...}]}]}`` or the older bare list.
    A vulnerability counts as open while the scanned version is affected; ``fixable`` means a fixed version exists.
    The count is only as complete as the scanner's advisory data."""
    deps = report.get("dependencies", []) if isinstance(report, dict) else list(report or [])
    open_vulns, packages = [], set()
    for d in deps:
        for v in d.get("vulns", []) or []:
            open_vulns.append({"package": d.get("name"), "version": d.get("version"), "id": v.get("id"),
                               "fixable": bool(v.get("fix_versions"))})
            packages.add(d.get("name"))
    fixable = sum(v["fixable"] for v in open_vulns)
    return {"open": len(open_vulns), "fixable": fixable, "no_fix_available": len(open_vulns) - fixable,
            "packages_affected": len(packages), "vulnerabilities": open_vulns}
