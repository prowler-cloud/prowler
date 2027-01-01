from typing import List

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.sagemaker.sagemaker_client import sagemaker_client
from prowler.providers.aws.services.sagemaker.sagemaker_service import (
    AWS_MANAGED_KMS_ALIAS_PREFIX,
    parse_kms_key_reference,
)


class sagemaker_compilation_job_output_encrypted_with_cmk(Check):
    """SageMaker compilation job outputs are encrypted with a customer-managed KMS key."""

    def execute(self) -> List[Check_Report_AWS]:
        """Return a finding for each compilation job whose output key is known."""
        findings = []
        for compilation_job in sagemaker_client.compilation_jobs.values():
            if not compilation_job.describe_succeeded:
                continue

            key_reference = compilation_job.output_kms_key_id
            prefix = f"SageMaker compilation job {compilation_job.name} output"
            status = None
            status_extended = None

            if not key_reference:
                status = "FAIL"
                status_extended = (
                    f"{prefix} is not encrypted with a customer-managed KMS key."
                )
            else:
                _, account, resource = parse_kms_key_reference(
                    key_reference,
                    compilation_job.region,
                    sagemaker_client.audited_account,
                )
                if (
                    resource.startswith(AWS_MANAGED_KMS_ALIAS_PREFIX)
                    or compilation_job.output_kms_key_manager == "AWS"
                ):
                    status = "FAIL"
                    status_extended = (
                        f"{prefix} is encrypted with AWS managed KMS key "
                        f"{key_reference}, not a customer-managed key."
                    )
                elif account != sagemaker_client.audited_account:
                    # AWS managed keys cannot be used from another account, so a
                    # key owned by a different account is customer-managed.
                    status = "PASS"
                    status_extended = (
                        f"{prefix} is encrypted with customer-managed KMS key "
                        f"{key_reference} from account {account}."
                    )
                elif compilation_job.output_kms_key_manager == "CUSTOMER":
                    status = "PASS"
                    status_extended = (
                        f"{prefix} is encrypted with customer-managed KMS key "
                        f"{key_reference}."
                    )

            if status is None:
                # KMS could not tell who manages the key (for example, a missing
                # kms:DescribeKey permission). The service already logged it.
                continue

            report = Check_Report_AWS(
                metadata=self.metadata(), resource=compilation_job
            )
            report.status = status
            report.status_extended = status_extended
            findings.append(report)

        return findings
