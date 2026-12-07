# Synthetic anti-pattern only, illustrating the failure class discussed for the modernization.
def department_record(user, record):
    if user.is_authenticated:
        return record  # No department-scoped authorization: unsafe.
