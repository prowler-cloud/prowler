from datetime import datetime, timedelta, timezone

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.route53.route53domains_client import (
    route53domains_client,
)

# Route 53 sends its first and last reminders at these intervals when
# automatic renewal is off. A domain still expiring in the last week
# warrants review even when automatic renewal is on.
FIRST_REMINDER = timedelta(days=45)
FINAL_REMINDER = timedelta(days=7)


class route53_domains_not_expiring_soon(Check):
    """Detect Route 53 registrations approaching expiry based on automatic renewal."""

    def execute(self) -> list[Check_Report_AWS]:
        """Evaluate each registered domain against the renewal warning window."""
        findings = []
        now = datetime.now(timezone.utc)
        for domain in route53domains_client.domains.values():
            expiry = domain.expiry
            if expiry is None:
                continue
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            else:
                expiry = expiry.astimezone(timezone.utc)
            remaining = expiry - now
            if domain.auto_renew is None and remaining > FINAL_REMINDER:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=domain)
            if remaining <= FINAL_REMINDER or (
                domain.auto_renew is False and remaining <= FIRST_REMINDER
            ):
                report.status = "FAIL"
            else:
                report.status = "PASS"
            if domain.auto_renew is None:
                renewal = "Automatic renewal status is unknown."
            else:
                state = "enabled" if domain.auto_renew else "disabled"
                renewal = f"Automatic renewal is {state}."
            verb = "expired" if expiry <= now else "expires"
            report.status_extended = (
                f"Route 53 domain {domain.name} {verb} on "
                f"{expiry:%Y-%m-%d at %H:%M:%S} UTC. {renewal}"
            )
            findings.append(report)

        return findings
