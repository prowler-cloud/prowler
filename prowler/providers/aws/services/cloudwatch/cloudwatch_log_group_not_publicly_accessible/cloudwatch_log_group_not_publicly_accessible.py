from fnmatch import fnmatchcase

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.cloudwatch.logs_client import logs_client
from prowler.providers.aws.services.iam.lib.policy import is_policy_public


class cloudwatch_log_group_not_publicly_accessible(Check):
    @staticmethod
    def _matches_log_group(resource: str, log_group_arn: str) -> bool:
        """Whether a policy resource covers the log group or its log streams."""
        # Log group ARNs end in ":*", which policies can omit
        pattern = resource.split(":log-stream:")[0]
        return fnmatchcase(log_group_arn, pattern) or fnmatchcase(
            log_group_arn.removesuffix(":*"), pattern
        )

    def execute(self):
        findings = []
        public_log_groups = []
        if (
            logs_client.resource_policies is not None
            and logs_client.log_groups is not None
        ):
            for resource_policies in logs_client.resource_policies.values():
                if resource_policies is not None:
                    for resource_policy in resource_policies:
                        statements = resource_policy.policy.get("Statement", [])
                        # IAM allows "Statement" to be a single object instead of a list
                        if isinstance(statements, dict):
                            statements = [statements]
                        for statement in statements:
                            # Another statement of the policy may be the public one
                            if not is_policy_public(
                                {"Statement": [statement]}, logs_client.audited_account
                            ):
                                continue
                            public_resources = statement.get("Resource", [])
                            if isinstance(public_resources, str):
                                public_resources = [public_resources]
                            for resource in public_resources:
                                for log_group in logs_client.log_groups.values():
                                    if self._matches_log_group(resource, log_group.arn):
                                        public_log_groups.append(log_group.arn)
            for log_group in logs_client.log_groups.values():
                report = Check_Report_AWS(metadata=self.metadata(), resource=log_group)
                report.status = "PASS"
                report.status_extended = (
                    f"Log Group {log_group.name} is not publicly accessible."
                )
                if log_group.arn in public_log_groups:
                    report.status = "FAIL"
                    report.status_extended = (
                        f"Log Group {log_group.name} is publicly accessible."
                    )

                findings.append(report)

        return findings
