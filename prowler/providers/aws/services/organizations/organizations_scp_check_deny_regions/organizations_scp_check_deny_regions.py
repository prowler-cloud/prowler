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
    if not organizations_enabled_regions:
        # With no configured regions there is nothing to verify, and
        # all() over an empty list would classify any statement as
        # restricting "all" of them.
        return None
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


def _policy_statements(policy):
    # Statements are not always list
    statements = policy.content.get("Statement", [])
    if type(statements) is not list:
        statements = [statements]
    return statements


def _target_ids(policy):
    target_ids = set()
    for target in policy.targets or []:
        if isinstance(target, dict):
            target_id = target.get("TargetId") or target.get("Id") or target.get("Arn")
        else:
            target_id = target
        if target_id:
            target_ids.add(target_id)
    return target_ids


# Global services whose requests are evaluated in us-east-1 regardless
# of where the caller sits. A conditionless Allow scoped only to these
# opens no regional endpoint beyond us-east-1.
_GLOBAL_SERVICE_REGIONS = {
    "cloudfront": "us-east-1",
    "iam": "us-east-1",
    "organizations": "us-east-1",
    "route53": "us-east-1",
}


def _allow_opens_other_regions(statement, organizations_enabled_regions):
    """Whether a conditionless Allow reaches beyond the configured regions.

    Action "*" or "*:*", as in the default FullAWSAccess policy, and
    any regional service action permit requests in every region. An
    Allow scoped only to global services reaches only their endpoint
    region, so it opens nothing extra when that region is configured.
    Anything unrecognised counts as opening other regions.
    """
    actions = statement.get("Action")
    if actions is None:
        # Allow with NotAction grants everything except the listed
        # actions, which includes regional services.
        return True
    if type(actions) is not list:
        actions = [actions]
    if not actions:
        return True
    for action in actions:
        if not isinstance(action, str) or ":" not in action:
            return True
        service = action.split(":", 1)[0].lower()
        if "*" in service or "?" in service:
            return True
        endpoint_region = _GLOBAL_SERVICE_REGIONS.get(service)
        if endpoint_region is None:
            return True
        if endpoint_region not in organizations_enabled_regions:
            return True
    return False


def _has_unconditional_allow(policy, organizations_enabled_regions):
    # An Allow statement without a Condition that reaches beyond the
    # configured regions, such as the default FullAWSAccess policy,
    # permits requests in other regions. SCP Allow statements attached
    # to the same target combine by union, so it keeps other regions
    # reachable next to a region-limited Allow policy on that target.
    return any(
        isinstance(statement, dict)
        and statement.get("Effect") == "Allow"
        and not statement.get("Condition")
        and _allow_opens_other_regions(statement, organizations_enabled_regions)
        for statement in _policy_statements(policy)
    )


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
                    scp_policies = organizations_client.organization.policies.get(
                        "SERVICE_CONTROL_POLICY", []
                    )
                    if scp_policies and not organizations_enabled_regions:
                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policies, but no AWS Regions are configured in organizations_enabled_regions, so whether operations are restricted to configured regions could not be verified."
                    else:
                        # Targets where an unconditional Allow applies,
                        # and whether such a policy has unknown targets
                        # and could apply to any of them.
                        unconditional_allow_target_ids = set()
                        has_unknown_unconditional_allow = False
                        has_partial_unconditional_allow = False
                        for policy in scp_policies:
                            if _has_unconditional_allow(
                                policy, organizations_enabled_regions
                            ):
                                # Keep the known targets, but a partial
                                # inventory may hide further targets, so
                                # absence from it proves nothing.
                                unconditional_allow_target_ids.update(
                                    _target_ids(policy)
                                )
                                if policy.targets is None:
                                    has_unknown_unconditional_allow = True
                                elif not policy.targets_complete:
                                    has_partial_unconditional_allow = True

                        # We use this flag if we find a statement that is restricting regions but not all the configured ones:
                        is_region_restricted_statement = False
                        # A region-restricting policy that is attached nowhere
                        # restricts nothing, so it can never produce a PASS.
                        # Remember it to explain the FAIL precisely.
                        unattached_restricting_policy_id = None
                        # Same for a policy whose targets could not be
                        # listed: attachment is unknown, not absent.
                        unknown_targets_restricting_policy_id = None
                        unknown_targets_partial_policy_id = None
                        # An Allow restriction whose targets all also
                        # carry an unconditional Allow restricts nothing,
                        # and one next to an unconditional Allow with
                        # unknown targets cannot be verified.
                        defeated_allow_policy_id = None
                        unverified_allow_policy_id = None
                        incomplete_allow_policy_id = None

                        for policy in scp_policies:
                            for statement in _policy_statements(policy):
                                restriction = _statement_region_restriction(
                                    statement, organizations_enabled_regions
                                )
                                if restriction == "all":
                                    if policy.targets:
                                        if statement.get("Effect") == "Allow":
                                            target_ids = _target_ids(policy)
                                            unrestricted_target_ids = (
                                                target_ids
                                                - unconditional_allow_target_ids
                                            )
                                            if (
                                                target_ids
                                                and not unrestricted_target_ids
                                            ):
                                                # Every known target is
                                                # defeated. That is definite
                                                # only with a complete target
                                                # inventory: unseen targets
                                                # may carry no unconditional
                                                # Allow.
                                                if policy.targets_complete:
                                                    defeated_allow_policy_id = policy.id
                                                else:
                                                    incomplete_allow_policy_id = (
                                                        policy.id
                                                    )
                                                continue
                                            if (
                                                has_unknown_unconditional_allow
                                                or has_partial_unconditional_allow
                                            ):
                                                unverified_allow_policy_id = policy.id
                                                continue
                                        # All defined regions are restricted by an
                                        # attached policy, we exit here.
                                        report.status = "PASS"
                                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {policy.id} restricting all configured regions found."
                                        findings.append(report)
                                        return findings
                                    if (
                                        policy.targets is None
                                        or not policy.targets_complete
                                    ):
                                        unknown_targets_restricting_policy_id = (
                                            policy.id
                                        )
                                    else:
                                        unattached_restricting_policy_id = policy.id
                                elif restriction == "some":
                                    if policy.targets:
                                        # Regions are restricted, but not the ones defined, we keep this finding, but we continue analyzing:
                                        is_region_restricted_statement = True
                                        report.status = "FAIL"
                                        report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policies {policy.id} restricting some AWS Regions, but not all the configured ones, please check config."
                                    elif (
                                        policy.targets is None
                                        or not policy.targets_complete
                                    ):
                                        unknown_targets_partial_policy_id = policy.id

                        # An unverified full restriction may already
                        # satisfy the check, so it takes precedence over
                        # an attached partial restriction. The same goes
                        # for the other precise explanations below.
                        if unknown_targets_restricting_policy_id:
                            report.status = "FAIL"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {unknown_targets_restricting_policy_id} restricting all configured regions, but its attached targets could not be listed, so whether it restricts any account could not be verified."
                        elif unverified_allow_policy_id:
                            report.status = "FAIL"
                            listing = (
                                "could not be listed"
                                if has_unknown_unconditional_allow
                                else "could not be fully listed"
                            )
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {unverified_allow_policy_id} restricting all configured regions, but the attached targets of an unconditional Allow SCP {listing}, so whether other AWS Regions remain reachable could not be verified."
                        elif incomplete_allow_policy_id:
                            report.status = "FAIL"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {incomplete_allow_policy_id} restricting all configured regions, but its attached targets could not be fully listed, so whether every target also carries an unconditional Allow SCP could not be verified."
                        elif defeated_allow_policy_id:
                            report.status = "FAIL"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {defeated_allow_policy_id} restricting all configured regions, but an unconditional Allow SCP also applies to the same target, so other AWS Regions remain reachable."
                        elif unknown_targets_partial_policy_id:
                            report.status = "FAIL"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {unknown_targets_partial_policy_id} restricting some AWS Regions, but its attached targets could not be listed, so whether it restricts any account could not be verified."
                        elif unattached_restricting_policy_id and not (
                            is_region_restricted_statement
                        ):
                            report.status = "FAIL"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policy {unattached_restricting_policy_id} restricting all configured regions, but it is not attached to any target, so it does not restrict any account."
                        elif not is_region_restricted_statement and scp_policies:
                            report.status = "FAIL"
                            report.status_extended = f"AWS Organization {organizations_client.organization.id} has SCP policies but don't restrict AWS Regions."

                findings.append(report)

        return findings
