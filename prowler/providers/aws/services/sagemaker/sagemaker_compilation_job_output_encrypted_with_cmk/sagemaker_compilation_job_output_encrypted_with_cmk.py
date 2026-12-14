from typing import List

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.sagemaker.sagemaker_client import sagemaker_client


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
            if compilation_job.output_kms_key_id:
                report.status = "PASS"
                report.status_extended = (
                    f"SageMaker compilation job {compilation_job.name} output is "
                    f"encrypted with KMS key {compilation_job.output_kms_key_id}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"SageMaker compilation job {compilation_job.name} output is "
                    f"not encrypted with a customer-managed KMS key."
                )
            findings.append(report)

        return findings
