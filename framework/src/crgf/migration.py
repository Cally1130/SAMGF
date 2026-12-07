"""Preflight-only deterministic legacy-account merge. No live migration or silent role escalation."""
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
