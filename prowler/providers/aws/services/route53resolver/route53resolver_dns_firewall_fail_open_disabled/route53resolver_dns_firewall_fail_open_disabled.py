from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.lib.logger import logger
from prowler.providers.aws.services.route53resolver.route53resolver_client import (
    route53resolver_client,
)


class route53resolver_dns_firewall_fail_open_disabled(Check):
    """Evaluate the local failure mode only for directly protected VPCs."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report one finding per VPC with a known failure mode and no Profile."""
        findings = []
        for config in route53resolver_client.vpc_firewall_configs.values():
            if (
                not config.association_collection_complete
                or not config.has_active_association
                or not config.firewall_config_retrieved
                or not config.arn
                or config.owner_id != route53resolver_client.audited_account
                or config.profile_association_state != "ABSENT"
                or config.firewall_fail_open not in ("DISABLED", "ENABLED")
            ):
                logger.info(
                    f"{config.region} -- Skipping DNS Firewall fail open evaluation "
                    f"for VPC {config.id}: direct association, VPC configuration, "
                    "or applicable Profile settings could not be established "
                    f"(Profile association state: {config.profile_association_state})."
                )
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=config)
            report.status = (
                "PASS" if config.firewall_fail_open == "DISABLED" else "FAIL"
            )
            report.status_extended = (
                f"DNS Firewall fail open is {config.firewall_fail_open.lower()} "
                f"for VPC {config.id} with a direct rule group association "
                "and no Route 53 Profile association."
            )
            findings.append(report)

        return findings
