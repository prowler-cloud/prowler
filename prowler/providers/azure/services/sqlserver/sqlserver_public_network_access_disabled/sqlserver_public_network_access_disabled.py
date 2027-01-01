from typing import List

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.sqlserver.sqlserver_client import sqlserver_client


class sqlserver_public_network_access_disabled(Check):
    """Ensure that Azure SQL logical servers have public network access disabled.

    - PASS: the server's public network access is set to `Disabled`.
    - FAIL: the server's public network access is `Enabled` or not set.
    """

    def execute(self) -> List[Check_Report_Azure]:
        findings = []
        for subscription, sql_servers in sqlserver_client.sql_servers.items():
            subscription_name = sqlserver_client.subscriptions.get(
                subscription, subscription
            )
            for sql_server in sql_servers:
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=sql_server
                )
                report.subscription = subscription
                report.status = "FAIL"
                report.status_extended = f"SQL Server {sql_server.name} from subscription {subscription_name} ({subscription}) does not have public network access disabled."
                if sql_server.public_network_access == "Disabled":
                    report.status = "PASS"
                    report.status_extended = f"SQL Server {sql_server.name} from subscription {subscription_name} ({subscription}) has public network access disabled."
                findings.append(report)

        return findings
