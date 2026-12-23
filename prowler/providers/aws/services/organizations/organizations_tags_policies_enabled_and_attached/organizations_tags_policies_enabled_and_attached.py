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
                    # Remember unknown attachments so a later detached
                    # policy cannot overwrite the unverified message:
                    # the report must not depend on policy order.
                    has_unknown_targets = False
                    for policy in organizations_client.organization.policies.get(
                        "TAG_POLICY", []
                    ):
                        if policy.targets:
                            report.status = "PASS"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has tag policies enabled and attached to an AWS account."
                        elif report.status != "PASS":
                            if policy.targets is None:
                                has_unknown_targets = True
                            if has_unknown_targets:
                                # Targets could not be listed, so
                                # attachment is unknown, not absent.
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has tag policies enabled, but their attached targets could not be listed, so whether they are attached could not be verified."
                            else:
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has tag policies enabled but not attached."

                findings.append(report)

        return findings
