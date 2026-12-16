from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.networking.networking_client import (
    networking_client,
)
from prowler.providers.kubernetes.services.networking.networking_models import CheckKind


class networking_network_policy_no_unrestricted_rules(Check):
    """Report explicit unrestricted rules in each configured Pod direction."""

    def execute(self) -> list[Check_Report_Kubernetes]:
        """Evaluate eligible Pods in the configured namespaces."""
        return networking_client.reports_for(CheckKind.UNRESTRICTED, self.metadata())
