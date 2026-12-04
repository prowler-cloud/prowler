from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.containerregistry.containerregistry_client import (
    containerregistry_client,
)


class containerregistry_anonymous_pull_disabled(Check):
    """Container Registry has anonymous pull disabled.

    - PASS: The registry does not allow unauthenticated clients to pull images.
    - FAIL: The registry allows unauthenticated clients to pull images.

    Registries for which Azure does not report the setting produce no finding.
    """

    def execute(self) -> list[Check_Report_Azure]:
        findings = []

        for subscription, registries in containerregistry_client.registries.items():
            subscription_name = containerregistry_client.subscriptions.get(
                subscription, subscription
            )
            for container_registry_info in registries.values():
                if container_registry_info.anonymous_pull_enabled is None:
                    continue

                report = Check_Report_Azure(
                    metadata=self.metadata(), resource=container_registry_info
                )
                report.subscription = subscription

                if container_registry_info.anonymous_pull_enabled:
                    report.status = "FAIL"
                    report.status_extended = f"Container Registry {container_registry_info.name} from subscription {subscription_name} ({subscription}) has anonymous pull enabled."
                else:
                    report.status = "PASS"
                    report.status_extended = f"Container Registry {container_registry_info.name} from subscription {subscription_name} ({subscription}) has anonymous pull disabled."

                findings.append(report)

        return findings
