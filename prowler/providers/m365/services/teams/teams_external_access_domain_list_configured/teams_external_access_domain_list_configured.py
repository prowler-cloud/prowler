from typing import List

from prowler.lib.check.models import Check, CheckReportM365
from prowler.providers.m365.services.teams.teams_client import teams_client


class teams_external_access_domain_list_configured(Check):
    """Check if Microsoft Teams external access is restricted by domain list or disabled.

    Verifies that external federation in Teams is either completely disabled or
    constrained through an explicit list of allowed or blocked external domains.
    """

    def execute(self) -> List[CheckReportM365]:
        """Execute the Teams external access domain list check.

        Returns:
            List[CheckReportM365]: A list containing a report with the result of the check.
        """
        findings = []
        user_settings = teams_client.user_settings
        if user_settings:
            report = CheckReportM365(
                metadata=self.metadata(),
                resource=user_settings,
                resource_name="Teams User Settings",
                resource_id="userSettings",
            )
            if not user_settings.allow_external_access:
                report.status = "PASS"
                report.status_extended = (
                    "External access is disabled in Microsoft Teams."
                )
            elif user_settings.allowed_domains:
                report.status = "PASS"
                report.status_extended = f"External access in Microsoft Teams is restricted to an allowed domains list ({len(user_settings.allowed_domains)} domain(s))."
            elif user_settings.blocked_domains:
                report.status = "PASS"
                report.status_extended = f"External access in Microsoft Teams is restricted with a blocked domains list ({len(user_settings.blocked_domains)} domain(s))."
            else:
                report.status = "FAIL"
                report.status_extended = "External access in Microsoft Teams is enabled for all external domains without an allowed or blocked domains list."

            findings.append(report)

        return findings
