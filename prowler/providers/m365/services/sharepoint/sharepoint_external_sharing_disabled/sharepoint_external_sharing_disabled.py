from typing import List

from prowler.lib.check.models import Check, CheckReportM365
from prowler.providers.m365.services.sharepoint.sharepoint_client import (
    sharepoint_client,
)


class sharepoint_external_sharing_disabled(Check):
    """
    Check if Microsoft 365 SharePoint external sharing is completely disabled.

    This check verifies that organization-level external sharing in SharePoint Online
    and OneDrive is set to the least permissive level (`Disabled`, "Only people in your
    organization"), preventing sharing with any external users or guests.
    """

    def execute(self) -> List[CheckReportM365]:
        """
        Execute the SharePoint external sharing disabled check.

        Returns:
            List[CheckReportM365]: A list containing a report with the result of the check.
        """
        findings = []
        settings = sharepoint_client.settings
        if settings:
            report = CheckReportM365(
                self.metadata(),
                resource=settings,
                resource_name="SharePoint Settings",
                resource_id="sharepointSettings",
            )
            report.status = "FAIL"
            report.status_extended = f"External sharing is enabled in SharePoint and OneDrive with sharing capability '{settings.sharingCapability}'."

            if settings.sharingCapability == "Disabled":
                report.status = "PASS"
                report.status_extended = "External sharing is disabled in SharePoint and OneDrive (only people in the organization can access shared content)."

            findings.append(report)
        return findings
