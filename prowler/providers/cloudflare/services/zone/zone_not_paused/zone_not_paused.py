from prowler.lib.check.models import Check, CheckReportCloudflare
from prowler.providers.cloudflare.services.zone.zone_client import zone_client


class zone_not_paused(Check):
    """Ensure that Cloudflare zones are not paused.

    When a Cloudflare zone is paused, Cloudflare acts as DNS only and routes
    traffic directly to the origin server. Origin IP addresses are exposed and
    edge security features such as WAF, DDoS mitigation, rate limiting, and
    edge SSL/TLS settings no longer apply.
    """

    def execute(self) -> list[CheckReportCloudflare]:
        """Execute the zone not paused check.

        Iterates through all Cloudflare zones and checks that each zone is not
        marked as paused.

        Returns:
            A list of CheckReportCloudflare objects with PASS status if the zone
            is not paused, or FAIL status if the zone is paused.
        """
        findings = []
        for zone in zone_client.zones.values():
            report = CheckReportCloudflare(
                metadata=self.metadata(),
                resource=zone,
            )
            if zone.paused:
                report.status = "FAIL"
                report.status_extended = (
                    f"Cloudflare zone {zone.name} is paused, bypassing edge "
                    "security features."
                )
            else:
                report.status = "PASS"
                report.status_extended = f"Cloudflare zone {zone.name} is not paused."
            findings.append(report)
        return findings
