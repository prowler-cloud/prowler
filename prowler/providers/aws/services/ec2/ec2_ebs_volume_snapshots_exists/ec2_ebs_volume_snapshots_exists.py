from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.ec2.ec2_client import ec2_client


class ec2_ebs_volume_snapshots_exists(Check):
    """EBS volumes have at least one completed snapshot."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report backup coverage established by completed snapshots."""
        findings = []
        for volume in ec2_client.volumes:
            has_completed_snapshot = ec2_client.volumes_with_snapshots.get(
                volume.id, False
            )
            if has_completed_snapshot is None:
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=volume)
            report.status = "FAIL"
            report.status_extended = (
                f"Completed snapshots not found for the EBS volume {volume.id}."
            )
            if has_completed_snapshot:
                report.status = "PASS"
                report.status_extended = (
                    f"Completed snapshots found for the EBS volume {volume.id}."
                )
            findings.append(report)
        return findings
