from typing import List

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.keyvault.keyvault_client import keyvault_client

APPROVED_STATUS = "approved"


class keyvault_private_endpoints(Check):
    """Ensure Azure Key Vault uses approved private endpoint connections."""

    def execute(self) -> List[Check_Report_Azure]:
        """Evaluate approved private endpoint connections on every Key Vault.

        Pending, rejected, and disconnected connections do not carry traffic, so
        only an approved connection passes.

        Returns:
            One finding per Key Vault with readable properties.
        """
        findings = []
        for subscription, key_vaults in keyvault_client.key_vaults.items():
            subscription_name = keyvault_client.subscriptions.get(
                subscription, subscription
            )
            for keyvault in key_vaults:
                if not keyvault.properties:
                    continue
                report = Check_Report_Azure(metadata=self.metadata(), resource=keyvault)
                report.subscription = subscription
                connections = keyvault.properties.private_endpoint_connections or []
                if any(
                    (conn.status or "").strip().lower() == APPROVED_STATUS
                    for conn in connections
                ):
                    report.status = "PASS"
                    report.status_extended = f"Keyvault {keyvault.name} from subscription {subscription_name} ({subscription}) is using private endpoints."
                elif connections:
                    report.status = "FAIL"
                    report.status_extended = f"Keyvault {keyvault.name} from subscription {subscription_name} ({subscription}) has private endpoint connections, but none are approved."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"Keyvault {keyvault.name} from subscription {subscription_name} ({subscription}) is not using private endpoints."
                findings.append(report)
        return findings
