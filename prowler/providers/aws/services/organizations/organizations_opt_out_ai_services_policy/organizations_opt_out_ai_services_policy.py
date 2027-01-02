from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.organizations.organizations_client import (
    organizations_client,
)


def _is_attached_to_root(policy) -> bool:
    """Return True when the policy is attached to the organization root.

    Only a root attachment opts out the whole organization. A policy
    attached nowhere, or only to OUs or accounts, leaves the rest of the
    organization opted in.
    """
    return any(
        isinstance(target, dict) and target.get("Type") == "ROOT"
        for target in policy.targets or []
    )


class organizations_opt_out_ai_services_policy(Check):
    def execute(self):
        findings = []

        if organizations_client.organization:
            if (
                organizations_client.organization.policies is not None
            ):  # Access Denied to list_policies
                report = Check_Report_AWS(
                    metadata=self.metadata(),
                    resource=organizations_client.organization,
                )
                report.region = organizations_client.region
                report.status = "FAIL"
                report.status_extended = (
                    "AWS Organizations is not in-use for this AWS Account."
                )

                if organizations_client.organization.status == "ACTIVE":
                    all_conditions_passed = False
                    opt_out_policies = organizations_client.organization.policies.get(
                        "AISERVICES_OPT_OUT_POLICY", []
                    )

                    if not opt_out_policies:
                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has no opt-out policy for AI services."
                    else:
                        # A compliant policy that is not attached to the
                        # root opts out at most part of the organization,
                        # so it can never produce a PASS. Remember the
                        # first one to explain the FAIL precisely.
                        compliant_policy_without_root = None
                        # A compliant policy whose targets could not be
                        # fully read might be root-attached on an unread
                        # page, so the outcome is undecidable.
                        compliant_policy_targets_unreadable = False
                        policy_content_unreadable = False
                        for policy in opt_out_policies:
                            if policy.content is None:
                                policy_content_unreadable = True
                                continue

                            opt_out_policy = (
                                policy.content.get("services", {})
                                .get("default", {})
                                .get("opt_out_policy", {})
                            )

                            condition_1 = opt_out_policy.get("@@assign") == "optOut"
                            condition_2 = opt_out_policy.get(
                                "@@operators_allowed_for_child_policies"
                            ) == ["@@none"]

                            if condition_1 and condition_2:
                                if _is_attached_to_root(policy):
                                    all_conditions_passed = True
                                    break
                                if not getattr(policy, "targets_complete", True):
                                    compliant_policy_targets_unreadable = True
                                    continue
                                if compliant_policy_without_root is None:
                                    compliant_policy_without_root = policy
                                continue

                            if not condition_1 and not condition_2:
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has not opted out of all AI services and it does not disallow child-accounts to overwrite the policy."
                            elif not condition_1:
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has not opted out of all AI services."
                            elif not condition_2:
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has opted out of all AI services but it does not disallow child-accounts to overwrite the policy."

                        if not all_conditions_passed and (
                            compliant_policy_targets_unreadable
                            or policy_content_unreadable
                        ):
                            # Content or root attachment could not be verified.
                            # Per the check status rules, unreadable
                            # data emits no finding.
                            return findings
                        if all_conditions_passed:
                            report.status = "PASS"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has opted out of all AI services and also disallows child-accounts to overwrite this policy."
                        elif compliant_policy_without_root is not None:
                            if compliant_policy_without_root.targets:
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has opt-out policy {compliant_policy_without_root.id} for AI services, but it is not attached to the organization root, so it does not opt out the whole organization."
                            else:
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has opt-out policy {compliant_policy_without_root.id} for AI services, but it is not attached to any target, so it does not opt out any account."

                findings.append(report)

        return findings
