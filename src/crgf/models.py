"""Technology-agnostic governance contracts. Organization adapters map to these concepts."""
from dataclasses import dataclass, field
from datetime import date
from typing import FrozenSet, Optional

@dataclass(frozen=True)
class Principal:
    person_key: str  # canonical identifier obtained from trusted identity provider
    active: bool     # status obtained from trusted identity provider
    org_roles: FrozenSet[str] = field(default_factory=frozenset)

@dataclass(frozen=True)
class Request:
    actor: Principal
    action: str
    organization: str
    department: str
    resource_department: str
    resource_id: str = ""

@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    policy_version: str

@dataclass(frozen=True)
class LegacyAccount:
    legacy_id: str
    external_person_key: str
    department: str
    role: str
    active: bool

@dataclass(frozen=True)
class IdentityChange:
    person_key: str
    active: bool
    effective_date: date
    source: str
    event_id: str
