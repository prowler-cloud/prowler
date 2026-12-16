from collections import defaultdict
from datetime import datetime, timezone

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.backup.ebs_restore_testing import (
    get_ebs_restore_tests,
)
from prowler.providers.common.provider import Provider


class ec2_ebs_volume_restore_testing_validated(Check):
    """Report EBS volumes with a successfully validated AWS Backup restore test."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report only explicit outcomes from an opted-in, scoped inventory."""
        provider = Provider.get_global_provider()
        config = provider.audit_config
        if (
            config.get("aws_backup_ebs_restore_testing_enabled") is not True
            or self.CheckID not in provider.audit_metadata.expected_checks
            or (provider.resource_filter_requested and not provider.audit_resources)
        ):
            return []

        from prowler.providers.aws.services.ec2.ec2_client import ec2_client

        by_region = defaultdict(dict)
        for volume in ec2_client.volumes:
            by_region[volume.region][volume.arn] = volume
        if not by_region:
            return []

        from prowler.providers.aws.services.backup.backup_client import backup_client

        days = config.get("aws_backup_ebs_restore_testing_days", 35)
        if type(days) is not int or not 1 <= days <= 365:
            days = 35
        now = datetime.now(timezone.utc)
        findings = []
        metadata = self.metadata()
        unit = "day" if days == 1 else "days"
        for region, volumes in by_region.items():
            tests = get_ebs_restore_tests(backup_client, region, volumes, now, days)
            if tests is None:
                continue
            # ListRestoreJobs has no retention guarantee. Absence of evidence
            # cannot establish that a volume had no successful test.
            for arn, test in tests.items():
                if test is None:
                    continue
                volume = volumes[arn]
                report = Check_Report_AWS(metadata=metadata, resource=volume)
                report.status = "PASS"
                report.status_extended = (
                    f"EBS volume {volume.id} has AWS Backup restore test {test.job_id} "
                    f"with successful validation within {days} {unit}."
                )
                report.raw = {
                    "restore_job_id": test.job_id,
                    "restore_testing_plan_arn": test.plan_arn,
                    "completion_date": test.completed_at.isoformat(),
                    "status": "COMPLETED",
                    "validation_status": "SUCCESSFUL",
                }
                findings.append(report)
        return findings
