"""Deterministic incident triage without unapproved external model calls."""
def triage(event):
    if event.get("kind") == "authorization_denied":
        return {"queue":"access-governance", "priority":"medium", "human_review":True}
    if event.get("kind") == "identity_sync_failed":
        return {"queue":"identity-operations", "priority":"high", "human_review":True}
    return {"queue":"general-operations", "priority":"normal", "human_review":True}
