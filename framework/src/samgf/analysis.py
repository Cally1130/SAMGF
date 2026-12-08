"""Offline educational rules; no LLM, CodeBERT, or automatic vulnerability proof."""
import re

def review_source(source):
    findings=[]
    # This regex intentionally catches a *pattern* and can miss real issues or flag safe code.
    auth = bool(re.search(r'authenticated|is_authenticated|login_required',source,re.I))
    scope = bool(re.search(r'authorize_department|check_department_permission|require_department_role',source,re.I))
    if auth and not scope:
        findings.append({"rule":"AUTH_WITHOUT_DEPARTMENT_AUTHZ", "severity":"review",
                         "message":"Authentication found without recognized department-scoped authorization call; human review required."})
    return findings
