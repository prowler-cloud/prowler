from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client
from prowler.providers.aws.services.iam.lib.policy import (
    get_forallvalues_on_single_valued_keys,
)


class iam_policy_no_forallvalues_with_single_valued_key(Check):
    """Customer managed IAM policy does not use ForAllValues with single-valued condition keys.

    ForAllValues is true when the condition key is missing from the request. On a single-valued
    key such as aws:ResourceTag/tag-key, an Allow statement written that way also applies to every
    request that does not carry the key, for example to resources without the tag.

    - PASS: No Allow statement applies ForAllValues to a known single-valued key, or every such
      use has a Null condition set to false on the same key.
    - FAIL: An Allow statement applies ForAllValues to a known single-valued key without that
      Null condition.
    - No finding: The policy document could not be retrieved. Never MANUAL; the service already
      logged the error.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Evaluate every customer managed IAM policy.

        Returns:
            list[Check_Report_AWS]: One report per customer managed policy whose document could
            be read.
        """
        findings = []
        for policy in iam_client.policies.values():
            # AWS managed policies cannot be edited and inline policies are a separate population
            if policy.type != "Custom":
                continue
            if not policy.attached and not iam_client.provider.scan_unused_services:
                continue
            if not policy.document:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=policy)
            report.region = iam_client.region

            uses = get_forallvalues_on_single_valued_keys(policy.document)
            if uses:
                details = ", ".join(
                    f"{operator} on {key} in statement {statement}"
                    for statement, operator, key in uses
                )
                report.status = "FAIL"
                report.status_extended = (
                    f"Custom Policy {policy.name} applies ForAllValues to single-valued "
                    "condition keys without a Null check, so the condition is also met "
                    f"when the key is missing from the request: {details}."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Custom Policy {policy.name} does not apply ForAllValues to "
                    "single-valued condition keys without a Null check."
                )
            findings.append(report)

        return findings
