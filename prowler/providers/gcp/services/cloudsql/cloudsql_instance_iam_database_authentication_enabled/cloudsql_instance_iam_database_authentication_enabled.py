from prowler.lib.check.models import Check, Check_Report_GCP
from prowler.providers.gcp.services.cloudsql.cloudsql_client import cloudsql_client


class cloudsql_instance_iam_database_authentication_enabled(Check):
    """Check IAM database authentication on supported Cloud SQL instances."""

    def execute(self) -> list[Check_Report_GCP]:
        """Report whether each applicable instance has its IAM flag enabled."""
        findings = []

        for instance in cloudsql_client.instances:
            if instance.instance_type == "ON_PREMISES_INSTANCE":
                continue

            if instance.version.startswith("POSTGRES_"):
                flag_name = "cloudsql.iam_authentication"
            elif (
                instance.version.startswith("MYSQL_")
                and instance.version != "MYSQL_5_6"
            ):
                flag_name = "cloudsql_iam_authentication"
            else:
                continue

            enabled = any(
                flag.get("name") == flag_name and flag.get("value") == "on"
                for flag in instance.flags
            )

            report = Check_Report_GCP(metadata=self.metadata(), resource=instance)
            report.status = "PASS" if enabled else "FAIL"
            state = "has" if enabled else "does not have"
            report.status_extended = (
                f"Cloud SQL instance {instance.name} {state} '{flag_name}' set to 'on'."
            )
            findings.append(report)

        return findings
