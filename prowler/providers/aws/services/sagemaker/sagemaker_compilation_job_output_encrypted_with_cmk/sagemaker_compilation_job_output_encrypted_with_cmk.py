from typing import List, Optional, Tuple

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.kms.kms_client import kms_client
from prowler.providers.aws.services.kms.kms_service import Key
from prowler.providers.aws.services.sagemaker.sagemaker_client import sagemaker_client

# AWS reserves this alias prefix for AWS managed keys; customers cannot use it.
AWS_MANAGED_ALIAS_PREFIX = "alias/aws/"


def _parse_kms_key_reference(
    key_reference: str, default_region: str, default_account: str
) -> Tuple[str, str, str]:
    """Split a KmsKeyId value into (region, account, resource).

    SageMaker accepts a key ID, a key ARN, an alias name or an alias ARN. The
    returned resource is ``key/<id>`` or ``alias/<name>`` for ARNs and the raw
    value otherwise; values that are not ARNs belong to the job's own region
    and account.
    """
    if key_reference.startswith("arn:"):
        parts = key_reference.split(":", 5)
        if len(parts) == 6:
            return parts[3], parts[4], parts[5]
    return default_region, default_account, key_reference


def _find_kms_key(region: str, resource: str, key_reference: str) -> Optional[Key]:
    """Return the KMS key that a KmsKeyId value points to, if it was collected."""
    for key in kms_client.keys:
        if key.region != region:
            continue
        if key_reference in (key.id, key.arn) or resource == f"key/{key.id}":
            return key
        if resource.startswith("alias/") and resource in (key.aliases or []):
            return key
    return None


class sagemaker_compilation_job_output_encrypted_with_cmk(Check):
    """SageMaker compilation job outputs are encrypted with a customer-managed KMS key."""

    def execute(self) -> List[Check_Report_AWS]:
        """Return a finding for each SageMaker compilation job that could be described."""
        findings = []
        for compilation_job in sagemaker_client.compilation_jobs.values():
            if not compilation_job.describe_succeeded:
                continue

            report = Check_Report_AWS(
                metadata=self.metadata(), resource=compilation_job
            )
            key_reference = compilation_job.output_kms_key_id
            prefix = f"SageMaker compilation job {compilation_job.name} output"

            if not key_reference:
                report.status = "FAIL"
                report.status_extended = (
                    f"{prefix} is not encrypted with a customer-managed KMS key."
                )
                findings.append(report)
                continue

            region, account, resource = _parse_kms_key_reference(
                key_reference,
                compilation_job.region,
                sagemaker_client.audited_account,
            )
            key = (
                _find_kms_key(region, resource, key_reference)
                if account == sagemaker_client.audited_account
                else None
            )

            if resource.startswith(AWS_MANAGED_ALIAS_PREFIX) or (
                key and key.manager == "AWS"
            ):
                report.status = "FAIL"
                report.status_extended = (
                    f"{prefix} is encrypted with AWS managed KMS key "
                    f"{key_reference}, not a customer-managed key."
                )
            elif account != sagemaker_client.audited_account:
                # AWS managed keys cannot be used from another account, so a
                # key owned by a different account is customer-managed.
                report.status = "PASS"
                report.status_extended = (
                    f"{prefix} is encrypted with customer-managed KMS key "
                    f"{key_reference} from account {account}."
                )
            elif key and key.manager == "CUSTOMER":
                report.status = "PASS"
                report.status_extended = (
                    f"{prefix} is encrypted with customer-managed KMS key "
                    f"{key_reference}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"{prefix} uses KMS key {key_reference}, which could not be "
                    f"confirmed as a customer-managed key."
                )
            findings.append(report)

        return findings
