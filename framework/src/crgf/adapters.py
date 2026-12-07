"""Only trusted adapters should construct Principal instances in real deployments."""
from dataclasses import dataclass
from typing import Protocol
from .models import Principal

class IdentityProvider(Protocol):
    def resolve(self, verified_external_claims: dict) -> Principal: ...

class ApprovedPolicySource(Protocol):
    def active_department_roles(self, person_key: str) -> list[tuple[str,str,str]]: ...

@dataclass
class SyntheticIdentityAdapter:
    """Test-only SSO stand-in. External identity keys are synthetic strings."""
    active_users: dict
    def resolve(self, verified_external_claims: dict) -> Principal:
        key=verified_external_claims.get("sub", "")
        if not key or key not in self.active_users:
            return Principal(key, False)
        return Principal(key, bool(self.active_users[key]))
