from typing import List

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.app.app_client import app_client


class app_remote_debugging_disabled(Check):
    """Ensure that Azure App Service web apps have remote debugging disabled.

    - PASS: remote debugging is turned off for the web app.
    - FAIL: remote debugging is turned on for the web app.

    Web apps whose site configuration could not be retrieved produce no finding.
    """

    def execute(self) -> List[Check_Report_Azure]:
        findings = []

        for (
            subscription_id,
            apps,
        ) in app_client.apps.items():
            subscription_name = app_client.subscriptions.get(
                subscription_id, subscription_id
            )
            for app in apps.values():
                if not app.configurations:
                    # Configuration unavailable: emit no finding.
                    continue
                report = Check_Report_Azure(metadata=self.metadata(), resource=app)
                report.subscription = subscription_id
                report.status = "FAIL"
                report.status_extended = f"Remote debugging is enabled for app '{app.name}' in subscription '{subscription_name} ({subscription_id})'."

                if not getattr(app.configurations, "remote_debugging_enabled", True):
                    report.status = "PASS"
                    report.status_extended = f"Remote debugging is disabled for app '{app.name}' in subscription '{subscription_name} ({subscription_id})'."

                findings.append(report)

        return findings
