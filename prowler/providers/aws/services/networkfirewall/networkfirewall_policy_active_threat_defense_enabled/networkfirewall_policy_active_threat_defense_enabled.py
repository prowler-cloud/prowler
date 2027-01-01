from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.networkfirewall.networkfirewall_client import (
    networkfirewall_client,
)


class networkfirewall_policy_active_threat_defense_enabled(Check):
    """Check Classic Network Firewall policies for Active Threat Defense."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report whether the AWS managed threat defense group blocks traffic."""
        findings = []
        for firewall in networkfirewall_client.network_firewalls.values():
            if (
                not firewall.policy_retrieved
                or not firewall.policy_arn
                or not firewall.policy_arn.split(":", 5)[-1].startswith(
                    "firewall-policy/"
                )
            ):
                continue

            partition = firewall.arn.split(":")[1]
            managed_prefix = (
                f"arn:{partition}:network-firewall:{firewall.region}:"
                "aws-managed:stateful-rulegroup/AttackInfrastructure"
            )
            managed_groups = {
                managed_prefix + "StrictOrder",
                managed_prefix + "ActionOrder",
            }
            blocking_groups = set(firewall.stateful_rule_groups) - set(
                firewall.stateful_rule_groups_alert_only
            )

            report = Check_Report_AWS(metadata=self.metadata(), resource=firewall)
            if managed_groups & blocking_groups:
                report.status = "PASS"
                report.status_extended = (
                    f"Network Firewall {firewall.name} policy has the AWS managed "
                    "Active Threat Defense rule group in blocking mode."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"Network Firewall {firewall.name} policy does not have the AWS "
                    "managed Active Threat Defense rule group in blocking mode."
                )
            findings.append(report)

        return findings
