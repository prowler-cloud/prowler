import re

# Conditions on any-user and any-group usually narrow the grant to specific
# principals, as in the policies that Oracle creates for its own services
BROAD_SUBJECT_PATTERN = re.compile(
    r"\ballow\s+(?:(?:dynamic-)?group\b|any-(?:user|group)\b(?!.*\bwhere\b))",
    re.IGNORECASE | re.DOTALL,
)


def grants_to_broad_subject(statement: str) -> bool:
    """Check if a policy statement grants permissions to groups or to everyone.

    Args:
        statement: The OCI IAM policy statement.

    Returns:
        True if the subject is a group, a dynamic group, or an unconditional
        any-user or any-group, False otherwise.
    """
    return bool(BROAD_SUBJECT_PATTERN.search(statement))
