"""Legacy-account consolidation (D1): a deterministic merge plan (no live changes, no silent role escalation),
and an approved, all-or-nothing executor with conflict reconciliation, rollback and post-migration validation."""
from collections import defaultdict
from .models import LegacyAccount

class MigrationConflict(ValueError): pass

def plan_merges(accounts: list[LegacyAccount]):
    groups = defaultdict(list)
    ids=set()
    for a in accounts:
        if not a.external_person_key or not a.department or not a.legacy_id:
            raise MigrationConflict("missing canonical identity, department, or legacy ID")
        if a.legacy_id in ids: raise MigrationConflict("duplicate legacy ID")
        ids.add(a.legacy_id)
        groups[a.external_person_key].append(a)
    result=[]
    for person_key, members in sorted(groups.items()):
        memberships = defaultdict(set)
        for account in members:
            if account.active:
                memberships[account.department].add(account.role)
        result.append({"person_key":person_key, "legacy_ids":sorted(a.legacy_id for a in members),
                       "proposed_active_roles":{k:sorted(v) for k,v in sorted(memberships.items())},
                       "requires_human_approval":True,
                       "warning":"Legacy roles are proposals only; confirm against current trusted IAM and least privilege."})
    return result


# ---------------------------------------------------------------- approved execution (D1)
class MergeExecutor:
    """Executes an approved merge plan: links legacy accounts to the person in the trusted identity source, and
    grants only the roles a person confirmed from the plan's proposals.

    - Approval: a person holding ``identity:migrate`` in the organization and department approves each batch;
      AI agents and service accounts cannot. Every approval, refusal, execution and rollback is audited.
    - Conflict reconciliation: a group is skipped, and reported, when its person is not in the trusted identity
      source or is inactive, when one of its legacy accounts is already linked to a different person, or when a
      confirmed role was not proposed by the plan. A skipped group is never partly applied.
    - All or nothing: a batch is applied in one database transaction and validated before it is committed; any
      failure leaves the database unchanged.
    - Rollback: every step is recorded, so an executed batch can be reversed (links removed, memberships restored
      to their earlier state).
    - Post-migration validation: ``validate_batch`` checks that each legacy account points to the intended
      person, that the person is active, and that the granted roles are in place (or, after a rollback, gone).
    """

    ACTION = "identity:migrate"
    MODULE = "legacy-migration"

    def __init__(self, service):
        self.s = service
        self.db = service.db

    def _authorize(self, approver, organization, department, resource_id):
        from .models import Request
        if approver.kind != "person":
            return False, "approver_must_be_a_person", self.s.policy.VERSION
        d = self.s.policy.evaluate(Request(approver, self.ACTION, organization, department, department,
                                           resource_id, 2))
        return d.allowed, d.reason, d.policy_version

    def _audit(self, approver, outcome, reason, organization, department, batch_id, version):
        self.s.audit.emit(actor=approver.person_key or "unknown", actor_type=approver.kind, action=self.ACTION,
                          outcome=outcome, reason=reason, organization=organization, department=department,
                          resource_id=batch_id, data_level=2, source_module=self.MODULE, policy_version=version,
                          correlation_id=batch_id)

    def _refuse(self, approver, reason, organization, department, batch_id, version):
        from .service import AccessDenied
        self._audit(approver, "deny", reason, organization, department, batch_id, version)
        raise AccessDenied(f"migration refused: {reason}")

    # ---------- reconciliation ----------
    def _reconcile(self, c, item, confirmed):
        problems = []
        person = c.execute("SELECT active FROM people WHERE person_key=?", (item["person_key"],)).fetchone()
        if person is None:
            problems.append("person_not_in_trusted_identity_source")
        elif not person["active"]:
            problems.append("person_inactive")
        links = []
        for lid in item["legacy_ids"]:
            row = c.execute("SELECT person_key FROM legacy_links WHERE legacy_id=?", (lid,)).fetchone()
            if row is None:
                links.append(lid)
            elif row["person_key"] != item["person_key"]:
                problems.append(f"legacy_id_linked_to_other_person:{lid}")
        for dept, roles in confirmed.items():
            proposed = set(item["proposed_active_roles"].get(dept, []))
            for role in roles:
                if role not in proposed:
                    problems.append(f"role_not_in_plan:{dept}:{role}")
                elif role not in self.s.policy.model.roles:
                    problems.append(f"role_not_in_policy:{dept}:{role}")
        return problems, links

    def execute(self, plan, approver, organization, department, approved_person_keys, confirmed_roles=None,
                batch_id=None) -> dict:
        """plan: the output of plan_merges. approved_person_keys: the groups a person approved.
        confirmed_roles: {person_key: {department: [roles]}}, each a role the plan proposed; the default grants none."""
        import uuid
        batch_id = batch_id or f"merge-{uuid.uuid4().hex[:10]}"
        allowed, reason, version = self._authorize(approver, organization, department, batch_id)
        if not allowed:
            self._refuse(approver, reason, organization, department, batch_id, version)
        approved, confirmed_roles = set(approved_person_keys), confirmed_roles or {}
        report = {"batch_id": batch_id, "executed": [], "conflicts": [], "not_approved": [],
                  "links_created": 0, "roles_granted": 0}
        with self.db.transaction() as c:
            c.execute("INSERT INTO migration_batches VALUES (?,?,?,?,?)",
                      (batch_id, organization, department, approver.person_key, "executed"))
            seq = 0
            for item in plan:
                key = item["person_key"]
                if key not in approved or not item.get("requires_human_approval"):
                    report["not_approved"].append(key)
                    continue
                confirmed = confirmed_roles.get(key, {})
                problems, links = self._reconcile(c, item, confirmed)
                if problems:
                    report["conflicts"].append({"person_key": key, "problems": problems})
                    continue
                for lid in links:
                    c.execute("INSERT INTO legacy_links VALUES (?,?)", (lid, key))
                    c.execute("INSERT INTO migration_steps VALUES (?,?,?,?,?,?,?,?,?)",
                              (batch_id, seq, "link", lid, key, None, None, None, None))
                    seq += 1
                for dept, roles in sorted(confirmed.items()):
                    for role in sorted(roles):
                        prev = c.execute("SELECT enabled FROM memberships WHERE person_key=? AND organization=? AND "
                                         "department=? AND role=?", (key, organization, dept, role)).fetchone()
                        c.execute("""INSERT INTO memberships VALUES(?,?,?,?,1) ON CONFLICT(person_key, organization,
                                  department, role) DO UPDATE SET enabled=1""", (key, organization, dept, role))
                        c.execute("INSERT INTO migration_steps VALUES (?,?,?,?,?,?,?,?,?)",
                                  (batch_id, seq, "membership", None, key, organization, dept, role,
                                   None if prev is None else prev["enabled"]))
                        seq += 1
                        report["roles_granted"] += 1
                report["links_created"] += len(links)
                report["executed"].append(key)
            check = self._validate(c, batch_id)
            if not check["valid"]:   # undo everything in this batch
                raise MigrationConflict("post-migration validation failed: " + "; ".join(check["problems"]))
        report["validation"] = check
        self._audit(approver, "allow", f"executed; groups={len(report['executed'])}; links={report['links_created']}; "
                    f"roles={report['roles_granted']}; conflicts={len(report['conflicts'])}; "
                    f"not_approved={len(report['not_approved'])}", organization, department, batch_id, version)
        return report

    def rollback(self, batch_id, approver) -> dict:
        batch = self.db.connection.execute("SELECT * FROM migration_batches WHERE batch_id=?", (batch_id,)).fetchone()
        if batch is None:
            raise MigrationConflict("unknown batch")
        org, dept = batch["organization"], batch["department"]
        allowed, reason, version = self._authorize(approver, org, dept, batch_id)
        if not allowed:
            self._refuse(approver, reason, org, dept, batch_id, version)
        if batch["status"] != "executed":
            raise MigrationConflict("batch already rolled back")
        with self.db.transaction() as c:
            steps = c.execute("SELECT * FROM migration_steps WHERE batch_id=? ORDER BY seq DESC", (batch_id,)).fetchall()
            for st in steps:
                if st["kind"] == "link":
                    c.execute("DELETE FROM legacy_links WHERE legacy_id=? AND person_key=?",
                              (st["legacy_id"], st["person_key"]))
                elif st["prev_enabled"] is None:
                    c.execute("DELETE FROM memberships WHERE person_key=? AND organization=? AND department=? AND role=?",
                              (st["person_key"], st["organization"], st["department"], st["role"]))
                else:
                    c.execute("UPDATE memberships SET enabled=? WHERE person_key=? AND organization=? AND department=? "
                              "AND role=?", (st["prev_enabled"], st["person_key"], st["organization"],
                                             st["department"], st["role"]))
            c.execute("UPDATE migration_batches SET status='rolled_back' WHERE batch_id=?", (batch_id,))
            check = self._validate(c, batch_id)
            if not check["valid"]:
                raise MigrationConflict("rollback validation failed: " + "; ".join(check["problems"]))
        self._audit(approver, "info", f"rolled_back; steps_reversed={len(steps)}", org, dept, batch_id, version)
        return {"batch_id": batch_id, "status": "rolled_back", "steps_reversed": len(steps), "validation": check}

    # ---------- post-migration identity validation ----------
    def validate_batch(self, batch_id) -> dict:
        return self._validate(self.db.connection, batch_id)

    @staticmethod
    def _validate(c, batch_id) -> dict:
        batch = c.execute("SELECT status FROM migration_batches WHERE batch_id=?", (batch_id,)).fetchone()
        if batch is None:
            return {"valid": False, "problems": ["unknown batch"]}
        rolled_back, problems = batch["status"] == "rolled_back", []
        for st in c.execute("SELECT * FROM migration_steps WHERE batch_id=? ORDER BY seq", (batch_id,)).fetchall():
            if st["kind"] == "link":
                row = c.execute("SELECT person_key FROM legacy_links WHERE legacy_id=?", (st["legacy_id"],)).fetchone()
                if rolled_back and row is not None and row["person_key"] == st["person_key"]:
                    problems.append(f"link_still_present:{st['legacy_id']}")
                if not rolled_back:
                    if row is None or row["person_key"] != st["person_key"]:
                        problems.append(f"legacy_id_not_linked_to_person:{st['legacy_id']}")
                    person = c.execute("SELECT active FROM people WHERE person_key=?", (st["person_key"],)).fetchone()
                    if person is None or not person["active"]:
                        problems.append(f"person_missing_or_inactive:{st['person_key']}")
            else:
                row = c.execute("SELECT enabled FROM memberships WHERE person_key=? AND organization=? AND department=? "
                                "AND role=?", (st["person_key"], st["organization"], st["department"],
                                               st["role"])).fetchone()
                want = (st["prev_enabled"] if rolled_back else 1)
                have = None if row is None else row["enabled"]
                if have != want:
                    problems.append(f"membership_state_unexpected:{st['person_key']}:{st['department']}:{st['role']}")
        return {"valid": not problems, "problems": problems, "status": batch["status"]}
