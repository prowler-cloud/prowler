from prowler.lib.check.models import Check, Check_Report_GCP
from prowler.providers.gcp.services.apikeys.apikeys_client import apikeys_client


class apikeys_api_restrictions_configured(Check):
    def execute(self) -> Check_Report_GCP:
        findings = []
        for key in apikeys_client.keys:
            report = Check_Report_GCP(
                metadata=self.metadata(),
                resource=key,
                location=apikeys_client.region,
            )
            report.status = "PASS"
            report.status_extended = f"API key {key.name} has restrictions configured."
            # Application restrictions (IPs, referrers, apps) don't limit the APIs
            api_targets = key.restrictions.get("apiTargets", [])
            if not api_targets or any(
                [
                    target.get("service") == "cloudapis.googleapis.com"
                    for target in api_targets
                ]
            ):
                report.status = "FAIL"
                report.status_extended = (
                    f"API key {key.name} does not have API restrictions configured."
                )
            findings.append(report)

        return findings
