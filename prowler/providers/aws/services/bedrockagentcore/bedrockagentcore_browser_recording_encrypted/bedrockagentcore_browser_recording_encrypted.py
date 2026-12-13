from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_client import (
    bedrockagentcore_client,
)
from prowler.providers.aws.services.s3.s3_client import s3_client


class bedrockagentcore_browser_recording_encrypted(Check):
    """Check the default encryption of AgentCore browser recording destinations."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report each recording browser whose destination could be assessed."""
        findings = []
        for browser in bedrockagentcore_client.browsers.values():
            if (
                not browser.detail_retrieved
                or not browser.recording_enabled
                or not browser.recording_bucket
            ):
                continue

            bucket = s3_client.buckets.get(
                f"arn:{s3_client.audited_partition}:s3:::{browser.recording_bucket}"
            )
            # A filtered, cross-account or unreadable bucket is indeterminate.
            if not bucket or bucket.encryption not in (
                "AES256",
                "aws:kms",
                "aws:kms:dsse",
            ):
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=browser)
            if bucket.encryption in ("aws:kms", "aws:kms:dsse") and bucket.kms_key_id:
                report.status = "PASS"
                report.status_extended = f"Bedrock AgentCore browser {browser.name} records to an S3 bucket with an explicit KMS key configured for default encryption."
            else:
                report.status = "FAIL"
                report.status_extended = f"Bedrock AgentCore browser {browser.name} records to an S3 bucket without an explicit KMS key configured for default encryption."
            findings.append(report)
        return findings
