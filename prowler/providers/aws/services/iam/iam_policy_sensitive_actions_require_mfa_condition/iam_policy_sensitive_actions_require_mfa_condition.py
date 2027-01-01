from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client
from prowler.providers.aws.services.iam.lib.policy import (
    get_effective_actions,
    has_mfa_condition,
)

# Actions capable of privilege escalation or credential creation, where
# requiring MFA at the point of use is a meaningful defense-in-depth control
# even when the calling principal already has MFA enabled on their account.
SENSITIVE_ACTIONS = {
    "iam:createaccesskey",
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
    "iam:passrole",
    "sts:assumerole",
}


class iam_policy_sensitive_actions_require_mfa_condition(Check):
    """Check that customer-managed IAM policies require MFA for sensitive actions.

    Flags statements that grant sensitive, escalation-capable actions
    (see SENSITIVE_ACTIONS) — including via wildcards like `iam:*` or a
    `NotAction` clause — without a Condition block requiring
    aws:MultiFactorAuthPresent.

    Only policies attached to IAM users or groups are evaluated. MFA is a
    control for human principals: sessions of roles assumed by AWS services,
    through OIDC or by role chaining never carry MFA context, so requiring it
    there would break the workload instead of improving security. Policies
    attached only to roles, or not attached at all, are skipped, as are
    policies whose document or attachments could not be retrieved.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check against customer-managed policies attached to users or groups.

        Returns:
            list[Check_Report_AWS]: One report per customer-managed policy
                attached to at least one IAM user or group, FAIL if any
                statement grants a sensitive action without an MFA condition
                (the report names the users and groups the policy is attached
                to), PASS otherwise.
        """
        findings = []

        for policy in iam_client.policies.values():
            if policy.type != "Custom":
                continue

            # Attachments come from ListEntitiesForPolicy, so they do not depend
            # on which users or groups were selected for the scan.
            entities = policy.entities or {}
            users = entities.get("Users", [])
            groups = entities.get("Groups", [])
            if not users and not groups:
                continue

            # Without the document nothing was evaluated, so a PASS would claim
            # compliance that was never checked.
            if not policy.document:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=policy)
            report.region = iam_client.region
            report.status = "PASS"
            report.status_extended = f"Custom Policy {report.resource_arn} does not allow sensitive actions without requiring MFA."

            statements = policy.document.get("Statement", [])
            if not isinstance(statements, list):
                statements = [statements]

            unprotected_actions = set()
            for statement in statements:
                if statement.get("Effect") != "Allow":
                    continue

                # Wrapping the single statement lets get_effective_actions
                # expand wildcards (e.g. iam:*) and NotAction clauses for
                # just this statement, using the same logic already
                # relied on elsewhere in this file.
                effective_actions = {
                    action.lower()
                    for action in get_effective_actions({"Statement": [statement]})
                }

                matched_actions = effective_actions & SENSITIVE_ACTIONS
                if matched_actions and not has_mfa_condition(statement):
                    unprotected_actions.update(matched_actions)

            if unprotected_actions:
                attached_parts = []
                if users:
                    attached_parts.append(f"users: {', '.join(users)}")
                if groups:
                    attached_parts.append(f"groups: {', '.join(groups)}")
                report.status = "FAIL"
                report.status_extended = (
                    f"Custom Policy {report.resource_arn} allows the following sensitive actions without requiring MFA: "
                    + ", ".join(f"'{action}'" for action in sorted(unprotected_actions))
                    + f". Attached to {'; '.join(attached_parts)}."
                )

            findings.append(report)

        return findings
