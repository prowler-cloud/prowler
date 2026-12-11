from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.recovery.recovery_client import recovery_client


class recovery_vault_immutability_enabled(Check):
    """
    Ensure that Recovery Services vaults have immutability enabled.

    This check evaluates whether each Recovery Services vault has immutability
    enabled, which blocks operations that could lead to the loss of recovery
    points.

    - PASS: The vault immutability state is Unlocked or Locked.
    - FAIL: The vault immutability state is Disabled or was never configured.
    """

    def execute(self) -> list[Check_Report_Azure]:
        findings = []

        for subscription_name, vaults in recovery_client.vaults.items():
            for vault in vaults.values():
                if vault.immutability_state is None:
                    continue

                report = Check_Report_Azure(metadata=self.metadata(), resource=vault)
                report.subscription = subscription_name

                if vault.immutability_state == "Locked":
                    report.status = "PASS"
                    report.status_extended = f"Recovery Services vault '{vault.name}' has immutability enabled and locked."
                elif vault.immutability_state == "Unlocked":
                    report.status = "PASS"
                    report.status_extended = f"Recovery Services vault '{vault.name}' has immutability enabled."
                else:
                    report.status = "FAIL"
                    report.status_extended = f"Recovery Services vault '{vault.name}' does not have immutability enabled."

                findings.append(report)

        return findings
