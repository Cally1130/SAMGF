"""Idempotent, sourced account activation/deactivation, effective as of application date."""
from datetime import date
from .models import IdentityChange
from .audit import AuditTrail

class AccountLifecycle:
    def __init__(self,db, trusted_sources=frozenset({"approved-hr-adapter"})):
        self.db=db
        self.trusted_sources=trusted_sources

    def apply(self,event: IdentityChange, today: date):
        if event.source not in self.trusted_sources:
            AuditTrail(self.db).emit(actor=event.source or "unknown", actor_type="service", action="identity:status",
                                     outcome="deny", reason="untrusted_source", resource_id=event.person_key,
                                     source_module="identity-lifecycle", correlation_id=event.event_id)
            raise PermissionError("untrusted identity status source")
        if event.effective_date > today: return "not_yet_effective"
        with self.db.transaction() as c:
            old=c.execute("SELECT event_id FROM lifecycle_events WHERE event_id=?",(event.event_id,)).fetchone()
            if old: return "already_processed"
            latest=c.execute("SELECT MAX(effective_date) AS latest FROM lifecycle_events WHERE person_key=?",
                             (event.person_key,)).fetchone()["latest"]
            # Do not allow stale/same-day conflicting status changes without trusted reconciliation.
            if latest and event.effective_date.isoformat() <= latest:
                return "stale_or_ambiguous_event"
            c.execute("INSERT INTO lifecycle_events VALUES(?,?,?,?,?)",
                      (event.event_id,event.person_key,event.effective_date.isoformat(),
                       "active" if event.active else "inactive",event.source))
            c.execute("INSERT INTO people VALUES(?,?) ON CONFLICT(person_key) DO UPDATE SET active=excluded.active",
                      (event.person_key,int(event.active)))
        AuditTrail(self.db).emit(actor=event.source, actor_type="service", action="identity:status",
                                 outcome="info", reason="active" if event.active else "inactive",
                                 resource_id=event.person_key, source_module="identity-lifecycle",
                                 correlation_id=event.event_id)
        return "applied"
