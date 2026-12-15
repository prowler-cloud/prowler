from typing import List

from prowler.lib.check.models import Check, CheckReportM365
from prowler.providers.m365.services.teams.teams_client import teams_client


class teams_external_users_cannot_start_conversations(Check):
    """Check if external users cannot start conversations.

    Attributes:
        metadata: Metadata associated with the check (inherited from Check).
    """

    def execute(self) -> List[CheckReportM365]:
        """Execute the check for external users cannot start conversations.

        This method checks if external users cannot start conversations.

        Returns:
            List[CheckReportM365]: A list of reports containing the result of the check.
        """
        findings = []
        external_access_policy = teams_client.external_access_policy
        user_settings = teams_client.user_settings
        if external_access_policy or user_settings:
            policy_disables = bool(
                external_access_policy
                and not external_access_policy.enable_teams_consumer_inbound
            )
            user_disables = bool(
                user_settings and not user_settings.allow_teams_consumer_inbound
            )
            if policy_disables:
                resource = external_access_policy
                resource_name = "Teams Global External Access Policy"
                resource_id = "teamsGlobalExternalAccessPolicy"
            elif user_disables:
                resource = user_settings
                resource_name = "Teams User Settings"
                resource_id = "userSettings"
            elif external_access_policy:
                resource = external_access_policy
                resource_name = "Teams Global External Access Policy"
                resource_id = "teamsGlobalExternalAccessPolicy"
            else:
                resource = user_settings
                resource_name = "Teams User Settings"
                resource_id = "userSettings"

            report = CheckReportM365(
                metadata=self.metadata(),
                resource=resource,
                resource_name=resource_name,
                resource_id=resource_id,
            )
            if policy_disables or user_disables:
                report.status = "PASS"
                report.status_extended = (
                    "External Teams users cannot initiate conversations."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    "External Teams users can initiate conversations."
                )

            findings.append(report)

        return findings
