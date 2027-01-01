"""Check Ensure IAM administrators cannot update tenancy Administrators group."""

import re

from prowler.lib.check.models import Check, Check_Report_OCI
from prowler.providers.oraclecloud.services.identity.identity_client import (
    identity_client,
)

# OCI policy keywords are case-insensitive.
TENANCY_MANAGE_STATEMENT = re.compile(
    r"\ballow\s+group\b.+?\bto\s+(?:manage|use)\s+(?P<resources>.+?)"
    r"\s+in\s+(?:tenancy|compartment\s+id\s+(?P<compartment>[^\s{}]+))"
    r"(?=\s|$)(?P<conditions>.*)",
    re.IGNORECASE | re.DOTALL,
)
SENSITIVE_RESOURCES = {"all-resources", "groups", "users"}


def _excludes_administrators(conditions: str) -> bool:
    """Check whether the conditions of a statement leave out the Administrators group.

    Args:
        conditions: Statement text after the location, uppercase, without spaces
            or quotes.

    Returns:
        True if a target.group.name condition that always applies cannot match
        Administrators.
    """
    conditions = conditions.removeprefix("WHERE")
    # Every condition in all {} applies, while the ones in any {} are optional
    blocks = 1
    while blocks:
        conditions, blocks = re.subn(
            r"(\w+)\{([^{}]*)\}",
            lambda block: block[2] if block[1] == "ALL" else "",
            conditions,
        )

    for condition in conditions.split(","):
        target = re.fullmatch(r"TARGET\.GROUP\.NAME(!?=)([^{}]+)", condition)
        if not target:
            continue
        operator, name = target.groups()
        if len(name) > 1 and name.startswith("/") and name.endswith("/"):
            pattern = re.sub(r"(?:\\\*)+", ".*", re.escape(name[1:-1]))
        else:
            pattern = re.escape(name)
        matches_administrators = bool(re.fullmatch(pattern, "ADMINISTRATORS"))
        if matches_administrators == (operator == "!="):
            return True
    return False


def _grants_unprotected_group_or_user_management(statement: str) -> bool:
    """Check whether a policy statement can be used to change the Administrators group.

    Args:
        statement: OCI policy statement.

    Returns:
        True if the statement grants manage or use on groups, users or every
        resource of the tenancy without excluding the Administrators group.
    """
    match = TENANCY_MANAGE_STATEMENT.search(statement)
    if not match:
        return False

    # The OCID of the tenancy is also the OCID of its root compartment
    compartment = (match["compartment"] or "").strip("'\"").lower()
    if compartment and compartment != identity_client.audited_tenancy.lower():
        return False

    resources = {resource.strip().lower() for resource in match["resources"].split(",")}
    if not resources & SENSITIVE_RESOURCES:
        return False

    # Separators inside quoted values and patterns are not part of the condition
    # syntax, and slashes only delimit a pattern outside quotes
    conditions = re.sub(
        r"'[^']*'|\"[^\"]*\"|/[^/]*/",
        lambda value: re.sub(
            r"[\s,{}=]" if value[0].startswith("/") else r"[\s,{}=/]", "_", value[0]
        ),
        match["conditions"],
    )
    conditions = re.sub(r"[\s'\"]", "", conditions).upper()
    return not _excludes_administrators(conditions)


class identity_iam_admins_cannot_update_tenancy_admins(Check):
    """Check Ensure IAM administrators cannot update tenancy Administrators group."""

    def execute(self) -> Check_Report_OCI:
        """Execute the identity_iam_admins_cannot_update_tenancy_admins check."""
        findings = []

        # Policies that grant manage/use on groups or users in tenancy must have
        # a where clause that leaves out the Administrators group

        for policy in identity_client.policies:
            # Skip default tenant admin policies
            if policy.name.lower() in ["tenant admin policy", "psm-root-policy"]:
                continue

            policy_has_issue = False
            problematic_statements = []

            for statement in policy.statements:
                if _grants_unprotected_group_or_user_management(statement):
                    policy_has_issue = True
                    problematic_statements.append(statement)

            if policy_has_issue:
                report = Check_Report_OCI(
                    metadata=self.metadata(),
                    resource=policy,
                    region=policy.region,
                    resource_name=policy.name,
                    resource_id=policy.id,
                    compartment_id=policy.compartment_id,
                )
                report.status = "FAIL"
                report.status_extended = (
                    f"Policy '{policy.name}' grants manage/use permissions on groups or users in tenancy "
                    f"without restricting access to the Administrators group. "
                    f"Problematic statements: {len(problematic_statements)}"
                )
                findings.append(report)

        # If no violations found, create a PASS finding
        if not findings and not identity_client.policies_lookup_failed:
            region = (
                identity_client.audited_regions[0].key
                if identity_client.audited_regions
                else "global"
            )
            report = Check_Report_OCI(
                metadata=self.metadata(),
                resource={},
                region=region,
                resource_name="IAM Policies",
                resource_id=identity_client.audited_tenancy,
                compartment_id=identity_client.audited_tenancy,
            )
            report.status = "PASS"
            report.status_extended = (
                "All IAM policies that grant manage/use permissions on groups or users "
                "properly restrict access to the Administrators group."
            )
            findings.append(report)

        return findings
