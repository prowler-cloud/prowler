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
    attached only to roles, or not attached at all, are skipped.
    """

    @staticmethod
    def _user_and_group_attachments() -> dict[str, dict[str, list[str]]]:
        """Map each policy ARN to the users and groups it is attached to."""
        attachments: dict[str, dict[str, list[str]]] = {}
        for kind, entities in (
            ("users", iam_client.users),
            ("groups", iam_client.groups),
        ):
            for entity in entities or []:
                for attached_policy in entity.attached_policies:
                    policy_arn = attached_policy.get("PolicyArn")
                    if policy_arn:
                        attachments.setdefault(policy_arn, {"users": [], "groups": []})[
                            kind
                        ].append(entity.name)
        return attachments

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
        attachments = self._user_and_group_attachments()

        for policy in iam_client.policies.values():
            if policy.type != "Custom":
                continue

            attached_to = attachments.get(policy.arn)
            if not attached_to:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=policy)
            report.region = iam_client.region
            report.status = "PASS"
            report.status_extended = f"Custom Policy {report.resource_arn} does not allow sensitive actions without requiring MFA."

            statements = policy.document.get("Statement", []) if policy.document else []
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
                if attached_to["users"]:
                    attached_parts.append(f"users: {', '.join(attached_to['users'])}")
                if attached_to["groups"]:
                    attached_parts.append(f"groups: {', '.join(attached_to['groups'])}")
                report.status = "FAIL"
                report.status_extended = (
                    f"Custom Policy {report.resource_arn} allows the following sensitive actions without requiring MFA: "
                    + ", ".join(f"'{action}'" for action in sorted(unprotected_actions))
                    + f". Attached to {'; '.join(attached_parts)}."
                )

            findings.append(report)

        return findings
