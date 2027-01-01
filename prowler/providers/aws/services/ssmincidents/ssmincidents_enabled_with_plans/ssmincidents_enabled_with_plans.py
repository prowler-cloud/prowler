from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.ssmincidents.ssmincidents_client import (
    ssmincidents_client,
)


class ssmincidents_enabled_with_plans(Check):
    """SSM Incidents replication set is ACTIVE and has at least one response plan.

    Incident Manager is closed to new customers since November 7, 2025, so accounts
    without a replication set cannot enable it and do not return findings.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Evaluate the existing SSM Incidents replication set, if any.

        Returns:
            A list with one report for the replication set, or an empty list if there
            is no replication set or it could not be retrieved.
        """
        findings = []
        if ssmincidents_client.replication_set:
            report = Check_Report_AWS(
                metadata=self.metadata(),
                resource=ssmincidents_client.replication_set[0],
            )
            report.resource_id = ssmincidents_client.audited_account
            report.region = ssmincidents_client.region
            report.resource_arn = ssmincidents_client.replication_set[0].arn
            report.resource_tags = []  # Not supported for replication sets
            report.status = "FAIL"
            report.status_extended = f"SSM Incidents replication set {ssmincidents_client.replication_set[0].arn} exists but not ACTIVE."
            if ssmincidents_client.replication_set[0].status == "ACTIVE":
                report.status_extended = f"SSM Incidents replication set {ssmincidents_client.replication_set[0].arn} is ACTIVE but no response plans exist."
                if ssmincidents_client.response_plans:
                    report.status = "PASS"
                    report.status_extended = f"SSM Incidents replication set {ssmincidents_client.replication_set[0].arn} is ACTIVE and has response plans."

            findings.append(report)

        return findings
