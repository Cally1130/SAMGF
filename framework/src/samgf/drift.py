"""Deliverable B2: Release Traceability and Drift Monitoring.

Each release is recorded with its full configuration, a canonical hash of that
configuration, the artifact digest, the change record and the approver. The
ledger can then (1) detect configuration drift between what was released and
what is running, and (2) check that a release is reproducible: rebuilding from
the recorded configuration yields the same configuration hash and artifact digest.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone


def config_hash(config: dict) -> str:
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _flatten(d: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in d.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten(v, key))
        else:
            out[key] = v
    return out


def diff_config(expected: dict, observed: dict) -> dict:
    e, o = _flatten(expected), _flatten(observed)
    return {"added": sorted(set(o) - set(e)), "removed": sorted(set(e) - set(o)),
            "changed": sorted(k for k in set(e) & set(o) if e[k] != o[k])}


class ReleaseLedger:
    def __init__(self, db, audit=None):
        self.db = db
        self.audit = audit
        with db.transaction() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS releases (
                version TEXT PRIMARY KEY, recorded_at TEXT NOT NULL, config TEXT NOT NULL,
                config_hash TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, ticket TEXT NOT NULL,
                approver TEXT NOT NULL)""")

    def record(self, version: str, config: dict, artifact_sha256: str, ticket: str, approver: str,
               recorded_at: str | None = None) -> dict:
        if not ticket or not approver:
            raise ValueError("a release needs a change record and an approver")
        entry = {"version": version, "recorded_at": recorded_at or datetime.now(timezone.utc).isoformat(),
                 "config": json.dumps(config, sort_keys=True), "config_hash": config_hash(config),
                 "artifact_sha256": artifact_sha256, "ticket": ticket, "approver": approver}
        with self.db.transaction() as c:
            c.execute("INSERT INTO releases VALUES (:version,:recorded_at,:config,:config_hash,:artifact_sha256,:ticket,:approver)", entry)
        if self.audit:
            self.audit.emit(actor=approver, actor_type="person", action="release:record", outcome="info",
                            reason="release_recorded", resource_id=version, source_module="release-ledger",
                            correlation_id=ticket)
        return entry

    def get(self, version: str) -> dict | None:
        row = self.db.connection.execute("SELECT * FROM releases WHERE version=?", (version,)).fetchone()
        return dict(row) if row else None

    def history(self) -> list:
        return [dict(r) for r in self.db.connection.execute("SELECT * FROM releases ORDER BY recorded_at")]

    def detect_drift(self, version: str, observed_config: dict) -> dict:
        entry = self.get(version)
        if entry is None:
            return {"version": version, "known_release": False, "drift": True}
        d = diff_config(json.loads(entry["config"]), observed_config)
        drift = bool(d["added"] or d["removed"] or d["changed"])
        if self.audit and drift:
            self.audit.emit(actor="drift-monitor", actor_type="service", action="config:drift", outcome="info",
                            reason="drift_detected", resource_id=version, source_module="release-ledger")
        return {"version": version, "known_release": True, "drift": drift, **d}

    def verify_reproducible(self, version: str, rebuilt_config: dict, rebuilt_artifact_sha256: str) -> dict:
        entry = self.get(version)
        if entry is None:
            return {"version": version, "reproducible": False, "reason": "no recorded configuration"}
        same_config = config_hash(rebuilt_config) == entry["config_hash"]
        same_artifact = rebuilt_artifact_sha256 == entry["artifact_sha256"]
        return {"version": version, "reproducible": same_config and same_artifact,
                "config_matches": same_config, "artifact_matches": same_artifact}
