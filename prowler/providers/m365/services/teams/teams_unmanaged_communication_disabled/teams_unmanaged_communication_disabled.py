from typing import List

from prowler.lib.check.models import Check, CheckReportM365
from prowler.providers.m365.services.teams.teams_client import teams_client


class teams_unmanaged_communication_disabled(Check):
    """Check if unmanaged communication is disabled in Teams admin center.

    Attributes:
        metadata: Metadata associated with the check (inherited from Check).
    """

    def execute(self) -> List[CheckReportM365]:
        """Execute the check for unmanaged communication disabled.

        This method checks if unmanaged communication is disabled in Teams admin center.

        Returns:
            List[CheckReportM365]: A list of reports containing the result of the check.
        """
        findings = []
        external_access_policy = teams_client.external_access_policy
        user_settings = teams_client.user_settings
        if external_access_policy or user_settings:
            resource = external_access_policy or user_settings
            report = CheckReportM365(
                metadata=self.metadata(),
                resource=resource,
                resource_name=(
                    "Teams Global External Access Policy"
                    if external_access_policy
                    else "Teams User Settings"
                ),
                resource_id=(
                    "teamsGlobalExternalAccessPolicy"
                    if external_access_policy
                    else "userSettings"
                ),
            )
            report.status = "FAIL"
            report.status_extended = "Teams users can communicate with unmanaged users."

            if (
                external_access_policy
                and not external_access_policy.enable_teams_consumer_access
            ) or (user_settings and not user_settings.allow_teams_consumer):
                report.status = "PASS"
                report.status_extended = (
                    "Teams users cannot communicate with unmanaged users."
                )

            findings.append(report)

        return findings
