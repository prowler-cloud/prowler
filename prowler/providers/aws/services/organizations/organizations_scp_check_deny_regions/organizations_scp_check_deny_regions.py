from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.organizations.organizations_client import (
    organizations_client,
)


def _statement_region_restriction(statement, organizations_enabled_regions):
    """Classify a statement by how it restricts the configured regions.

    Returns "all" when the statement restricts every configured region,
    "some" when it restricts regions but not all the configured ones, and
    None when it does not restrict regions at all.
    """
    # Deny if Condition = {"StringNotEquals": {"aws:RequestedRegion": [region1, region2]}}
    # Allow if Condition = {"StringEquals": {"aws:RequestedRegion": [region1, region2]}}
    if not isinstance(statement, dict):
        return None
    condition_operator = {"Deny": "StringNotEquals", "Allow": "StringEquals"}.get(
        statement.get("Effect")
    )
    if condition_operator is None:
        return None

    condition = statement.get("Condition")
    if not isinstance(condition, dict):
        return None
    operator_condition = condition.get(condition_operator)
    if not isinstance(operator_condition, dict):
        return None
    restricted_regions = operator_condition.get("aws:RequestedRegion")
    if restricted_regions is None:
        return None

    # The region list is not always a list
    if type(restricted_regions) is not list:
        restricted_regions = [restricted_regions]

    if all(region in restricted_regions for region in organizations_enabled_regions):
        return "all"
    return "some"


class organizations_scp_check_deny_regions(Check):
    def execute(self):
        findings = []
        organizations_enabled_regions = organizations_client.audit_config.get(
            "organizations_enabled_regions", []
        )

        if organizations_client.organization:
            if (
                organizations_client.organization.policies is not None
            ):  # Access denied to list policies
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
                    report.status_extended = f"AWS Organizations {organizations_client.organization.id} does not have SCP policies."
                    # We use this flag if we find a statement that is restricting regions but not all the configured ones:
                    is_region_restricted_statement = False
                    # A region-restricting policy that is attached nowhere
                    # restricts nothing, so it can never produce a PASS.
                    # Remember it to explain the FAIL precisely.
                    unattached_restricting_policy_id = None
                    # Same for a policy whose targets could not be
                    # listed: attachment is unknown, not absent.
                    unknown_targets_restricting_policy_id = None

                    for policy in organizations_client.organization.policies.get(
                        "SERVICE_CONTROL_POLICY", []
                    ):
                        # Statements are not always list
                        statements = policy.content.get("Statement", [])
                        if type(statements) is not list:
                            statements = [statements]

                        for statement in statements:
                            restriction = _statement_region_restriction(
                                statement, organizations_enabled_regions
                            )
                            if restriction == "all":
                                if policy.targets:
                                    # All defined regions are restricted by an
                                    # attached policy, we exit here.
                                    report.status = "PASS"
                                    report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {policy.id} restricting all configured regions found."
                                    findings.append(report)
                                    return findings
                                if policy.targets is None:
                                    unknown_targets_restricting_policy_id = policy.id
                                else:
                                    unattached_restricting_policy_id = policy.id
                            elif restriction == "some" and policy.targets:
                                # Regions are restricted, but not the ones defined, we keep this finding, but we continue analyzing:
                                is_region_restricted_statement = True
                                report.status = "FAIL"
                                report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policies {policy.id} restricting some AWS Regions, but not all the configured ones, please check config."

                    if unknown_targets_restricting_policy_id and not (
                        is_region_restricted_statement
                    ):
                        report.status = "FAIL"
                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {unknown_targets_restricting_policy_id} restricting all configured regions, but its attached targets could not be listed, so whether it restricts any account could not be verified."
                    elif unattached_restricting_policy_id and not (
                        is_region_restricted_statement
                    ):
                        report.status = "FAIL"
                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {unattached_restricting_policy_id} restricting all configured regions, but it is not attached to any target, so it does not restrict any account."
                    elif not is_region_restricted_statement:
                        report.status = "FAIL"
                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policies but don't restrict AWS Regions."

                findings.append(report)

        return findings
