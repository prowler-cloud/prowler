from typing import List

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.keyvault.keyvault_client import keyvault_client


class keyvault_public_network_access_disabled(Check):
    """Ensure Azure Key Vault has public network access disabled.

    Evaluates the Key Vault's `publicNetworkAccess` property independently of
    whether private endpoints are configured:
    - PASS: `publicNetworkAccess` is `Disabled`.
    - FAIL: `publicNetworkAccess` is `Enabled` or unset (Azure defaults to enabled).

    Vaults whose properties could not be read produce no finding.
    """

    def execute(self) -> List[Check_Report_Azure]:
        """Evaluate public network access settings on every Key Vault.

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
                if keyvault.properties.public_network_access_disabled:
                    report.status = "PASS"
                    report.status_extended = f"Keyvault {keyvault.name} from subscription {subscription_name} ({subscription}) has public network access disabled."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"Keyvault {keyvault.name} from subscription {subscription_name} ({subscription}) has public network access enabled."
                findings.append(report)
        return findings
