from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.s3.s3_client import s3_client


class s3_pre2023_objects_not_encrypted(Check):
    """S3 bucket has no unencrypted objects last modified before January 5, 2023.

    - PASS: The whole bucket was scanned and no unencrypted object was found.
    - FAIL: An object last modified before January 5, 2023 is not encrypted.
    - MANUAL: The scan did not finish (object limit reached, access denied or any
      other error), so the status cannot be asserted.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Evaluate the pre-2023 object scan of every audited bucket.

        Returns:
            list[Check_Report_AWS]: One report per bucket (empty when the check is
            disabled via configuration).
        """
        findings = []

        if not s3_client.audit_config.get(
            "s3_pre2023_objects_not_encrypted_enabled", False
        ):
            return findings

        for bucket in s3_client.buckets.values():
            scan = bucket.pre2023_object_scan
            report = Check_Report_AWS(metadata=self.metadata(), resource=bucket)

            # MANUAL is the default: PASS requires a scan explicitly completed.
            report.status = "MANUAL"
            if scan is None:
                report.status_extended = f"Cannot evaluate objects last modified before January 5, 2023 in S3 Bucket {bucket.name}: the bucket was not scanned."
            elif scan.unencrypted_object is not None:
                report.status = "FAIL"
                report.status_extended = f"S3 Bucket {bucket.name} has at least one unencrypted object last modified before January 5, 2023: {scan.unencrypted_object}."
            elif scan.completed:
                report.status = "PASS"
                report.status_extended = f"S3 Bucket {bucket.name} has no unencrypted current objects last modified before January 5, 2023."
            elif scan.limit_reached:
                report.status_extended = f"S3 Bucket {bucket.name} has more objects than the configured limit: no unencrypted object last modified before January 5, 2023 was found in the first {scan.scanned_objects} objects, but the rest were not scanned. Increase s3_pre2023_max_objects to scan the whole bucket."
            elif scan.error_code in ("AccessDenied", "403"):
                # HeadObject has no response body, so its code is the HTTP status
                report.status_extended = f"Access Denied when scanning objects in S3 Bucket {bucket.name}. Verify that the scanning credentials are allowed to call s3:ListBucket and s3:GetObject."
            else:
                report.status_extended = f"Could not scan all objects in S3 Bucket {bucket.name}: {scan.error_message}."

            findings.append(report)

        return findings
