from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.machinelearning.machinelearning_client import (
    machinelearning_client,
)


class machinelearning_workspace_public_network_access_disabled(Check):
    """Machine Learning workspace has public network access disabled."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate public network access on every Machine Learning workspace.

        Returns:
            One finding per workspace.
        """
        findings = []
        for subscription_id, workspaces in machinelearning_client.workspaces.items():
            subscription_name = machinelearning_client.subscriptions.get(
                subscription_id, subscription_id
            )
            for workspace in workspaces.values():
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=workspace
                )
                report.subscription = subscription_id
                kind = f" (kind {workspace.kind})" if workspace.kind else ""
                prefix = f"Machine Learning workspace {workspace.name}{kind} from subscription {subscription_name} ({subscription_id})"
                if workspace.public_network_access:
                    report.status = "FAIL"
                    report.status_extended = (
                        f"{prefix} has public network access enabled."
                    )
                else:
                    report.status = "PASS"
                    report.status_extended = (
                        f"{prefix} has public network access disabled."
                    )
                findings.append(report)
        return findings
