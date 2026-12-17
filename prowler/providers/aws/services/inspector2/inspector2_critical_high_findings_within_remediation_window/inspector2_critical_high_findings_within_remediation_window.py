from datetime import datetime, timedelta, timezone

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.inspector2.inspector2_client import (
    inspector2_client,
)
from prowler.providers.aws.services.inspector2.inspector2_service import (
    DEFAULT_REMEDIATION_WINDOW_SEVERITIES,
)

DEFAULT_REMEDIATION_WINDOW_DAYS = 14


class inspector2_critical_high_findings_within_remediation_window(Check):
    """Ensure critical and high Inspector2 findings are remediated within the configured window."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report, per Region, whether any in-scope finding is older than the remediation window."""
        findings = []
        window_days = inspector2_client.audit_config.get(
            "inspector2_remediation_window_days",
            DEFAULT_REMEDIATION_WINDOW_DAYS,
        )
        severities = ", ".join(
            inspector2_client.audit_config.get(
                "inspector2_remediation_window_severities",
                DEFAULT_REMEDIATION_WINDOW_SEVERITIES,
            )
        )
        now = datetime.now(timezone.utc)
        window = timedelta(days=window_days)
        for inspector in inspector2_client.inspectors:
            if inspector.status != "ENABLED":
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=inspector)
            if inspector.oldest_remediation_window_findings is None:
                report.status = "MANUAL"
                report.status_extended = (
                    f"Inspector2 findings could not be retrieved in region {inspector.region}; "
                    "verify the inspector2:ListFindings permission."
                )
                findings.append(report)
                continue
            oldest = next(
                (
                    finding
                    for finding in inspector.oldest_remediation_window_findings
                    if finding.first_observed_at
                ),
                None,
            )
            oldest_age = now - oldest.first_observed_at if oldest else None
            if oldest_age and oldest_age > window:
                report.status = "FAIL"
                report.status_extended = (
                    f"Inspector2 has active {severities} findings in region {inspector.region} "
                    f"not remediated within {window_days} days, the oldest ({oldest.severity}) "
                    f"first observed {oldest_age.days} days ago."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Inspector2 has no active {severities} findings in region {inspector.region} "
                    f"first observed more than {window_days} days ago."
                )
            findings.append(report)
        return findings
