from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.machinelearning.machinelearning_client import (
    machinelearning_client,
)
from prowler.providers.azure.services.machinelearning.machinelearning_service import (
    Workspace,
)

APPROVED_STATUS = "approved"


def _has_approved_connection(workspace: Workspace) -> bool:
    """Decide whether the workspace has an approved private endpoint connection.

    Args:
        workspace: Machine Learning workspace.

    Returns:
        True if at least one connection is in the `Approved` state.
    """
    return any(
        status.lower() == APPROVED_STATUS
        for status in workspace.private_endpoint_connection_statuses
    )


class machinelearning_workspace_uses_private_endpoint(Check):
    """Machine Learning workspace has an approved private endpoint connection."""

    def execute(self) -> list[Check_Report_Azure]:
        """Evaluate private endpoint connections on every Machine Learning workspace.

        Only an approved connection carries traffic. A hub-based project is
        reached through its hub's private endpoint, so it also passes when its
        hub has an approved connection. A project with no approved connection
        of its own whose hub was not scanned or could not be read gets no
        finding.

        Returns:
            One finding per workspace, except those projects.
        """
        workspaces_by_id = {
            workspace_id.lower(): workspace
            for workspaces in machinelearning_client.workspaces.values()
            for workspace_id, workspace in workspaces.items()
        }
        findings = []
        for subscription_id, workspaces in machinelearning_client.workspaces.items():
            subscription_name = machinelearning_client.subscriptions.get(
                subscription_id, subscription_id
            )
            for workspace in workspaces.values():
                hub = None
                if workspace.hub_resource_id:
                    hub = workspaces_by_id.get(workspace.hub_resource_id.lower())
                    if hub is None and not _has_approved_connection(workspace):
                        continue
                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=workspace
                )
                report.subscription = subscription_id
                kind = f" (kind {workspace.kind})" if workspace.kind else ""
                prefix = f"Machine Learning workspace {workspace.name}{kind} from subscription {subscription_name} ({subscription_id})"
                if _has_approved_connection(workspace):
                    report.status = "PASS"
                    report.status_extended = (
                        f"{prefix} has an approved private endpoint connection."
                    )
                elif hub and _has_approved_connection(hub):
                    report.status = "PASS"
                    report.status_extended = f"{prefix} uses the approved private endpoint connection of its hub {hub.name}."
                elif hub:
                    report.status = "FAIL"
                    report.status_extended = f"{prefix} has no approved private endpoint connection, and neither does its hub {hub.name}."
                else:
                    report.status = "FAIL"
                    report.status_extended = (
                        f"{prefix} has no approved private endpoint connection."
                    )
                findings.append(report)
        return findings
