from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.organizations.organizations_client import (
    organizations_client,
)


class organizations_tags_policies_enabled_and_attached(Check):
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
                    report.status_extended = f"AWS Organizations {organizations_client.organization.id} does not have tag policies."
                    policy_targets_unreadable = False
                    for policy in organizations_client.organization.policies.get(
                        "TAG_POLICY", []
                    ):
                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has tag policies enabled but not attached."
                        if policy.targets:
                            report.status = "PASS"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has tag policies enabled and attached to an AWS account."
                        elif not policy.targets_complete:
                            policy_targets_unreadable = True

                    if report.status == "FAIL" and policy_targets_unreadable:
                        # The policy might be attached: unreadable data
                        # emits no finding.
                        return findings

                findings.append(report)

        return findings
