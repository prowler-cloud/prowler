from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.cloudtrail.cloudtrail_client import (
    cloudtrail_client,
)


class cloudtrail_s3_log_delivery_no_errors(Check):
    """Check active CloudTrail trails for reported S3 log delivery errors."""

    def execute(self) -> list[Check_Report_AWS]:
        """Return one finding per logging trail with a readable regional status."""
        findings = []
        for trail in (cloudtrail_client.trails or {}).values():
            if (
                not trail.name
                or trail.status_error
                or not trail.is_logging
                or trail.has_s3_delivery_error is None
            ):
                continue

            # GetTrailStatus describes the queried Region, which can differ
            # from the home Region of a multi-Region trail.
            report = Check_Report_AWS(metadata=self.metadata(), resource=trail)
            if trail.has_s3_delivery_error:
                report.status = "FAIL"
                report.status_extended = f"CloudTrail reports an S3 log delivery error for trail {trail.name} in {trail.region}."
            else:
                report.status = "PASS"
                report.status_extended = f"CloudTrail reports no S3 log delivery error for trail {trail.name} in {trail.region}."
            findings.append(report)

        return findings
