from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.iam_client import iam_client
from prowler.providers.aws.services.iam.lib.policy import (
    check_admin_access,
    check_full_service_access,
)
from prowler.providers.aws.services.iam.lib.privilege_escalation import (
    check_privilege_escalation,
)


class bedrock_api_key_no_administrative_privileges(Check):
    def execute(self):
        findings = []
        for api_key in iam_client.service_specific_credentials:
            if api_key.service_name != "bedrock.amazonaws.com":
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=api_key)
            report.status = "PASS"
            report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has no administrative privileges."
            unread_policies = (
                api_key.user.attached_policies is None
                or api_key.user.inline_policies is None
            )
            for attached_policy in api_key.user.attached_policies or []:
                policy_arn = attached_policy["PolicyArn"]
                policy = iam_client.policies.get(policy_arn)
                if policy is None or not policy.document:
                    unread_policies = True
                    continue
                policy_document = policy.document
                if check_admin_access(policy_document):
                    report.status = "FAIL"
                    report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has administrative privileges through attached policy {attached_policy['PolicyName']}."
                    break
                elif check_privilege_escalation(policy_document):
                    report.status = "FAIL"
                    report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has privilege escalation through attached policy {attached_policy['PolicyName']}."
                    break
                elif check_full_service_access("bedrock", policy_document):
                    report.status = "FAIL"
                    report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has full service access through attached policy {attached_policy['PolicyName']}."
                    break
            for inline_policy_name in api_key.user.inline_policies or []:
                inline_policy_arn = f"{api_key.user.arn}:policy/{inline_policy_name}"
                policy = iam_client.policies.get(inline_policy_arn)
                if policy is None or not policy.document:
                    unread_policies = True
                    continue
                policy_document = policy.document
                if check_admin_access(policy_document):
                    report.status = "FAIL"
                    report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has administrative privileges through inline policy {inline_policy_name}."
                    break
                elif check_privilege_escalation(policy_document):
                    report.status = "FAIL"
                    report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has privilege escalation through inline policy {inline_policy_name}."
                    break
                elif check_full_service_access("bedrock", policy_document):
                    report.status = "FAIL"
                    report.status_extended = f"API key {api_key.id} in user {api_key.user.name} has full service access through inline policy {inline_policy_name}."
                    break
            # Policies that could not be read cannot prove a PASS
            if report.status == "PASS" and unread_policies:
                continue
            findings.append(report)

        return findings
