from typing import List

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.postgresql.postgresql_client import (
    postgresql_client,
)


class postgresql_flexible_server_public_network_access_disabled(Check):
    """Ensure that Azure PostgreSQL flexible servers have public network access disabled.

    - PASS: the server's public network access is set to `Disabled`.
    - FAIL: the server's public network access is set to `Enabled`.

    Servers whose network profile could not be read produce no finding.
    """

    def execute(self) -> List[Check_Report_Azure]:
        findings = []
        for (
            subscription,
            flexible_servers,
        ) in postgresql_client.flexible_servers.items():
            subscription_name = postgresql_client.subscriptions.get(
                subscription, subscription
            )
            for server in flexible_servers:
                if server.public_network_access is None:
                    continue
                report = Check_Report_Azure(metadata=self.metadata(), resource=server)
                report.subscription = subscription
                if server.public_network_access == "Disabled":
                    report.status = "PASS"
                    report.status_extended = f"Flexible Postgresql server {server.name} from subscription {subscription_name} ({subscription}) has public network access disabled."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"Flexible Postgresql server {server.name} from subscription {subscription_name} ({subscription}) does not have public network access disabled."
                findings.append(report)

        return findings
