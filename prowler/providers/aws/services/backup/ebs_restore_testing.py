"""Collect AWS Backup restore testing evidence for selected EBS volumes."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from prowler.lib.logger import logger

if TYPE_CHECKING:
    from prowler.providers.aws.services.backup.backup_service import Backup
    from prowler.providers.aws.services.ec2.ec2_service import Volume


@dataclass(frozen=True, order=True)
class ValidatedRestore:
    """A successful test, ordered by completion time with a stable tie breaker."""

    completed_at: datetime
    job_id: str
    plan_arn: str


def _restore_jobs(pages: Iterable[dict]) -> Iterator[dict]:
    """Reject incomplete pagination before exposing any results to the check."""
    tokens = set()
    complete = False
    for page in pages:
        token = page.get("NextToken")
        if token is not None and (not isinstance(token, str) or token in tokens):
            raise ValueError("Invalid restore job pagination token")
        complete = not token
        if token:
            tokens.add(token)
        if not isinstance(page.get("RestoreJobs"), list):
            raise ValueError("Missing restore jobs")
        yield from page["RestoreJobs"]
    if not complete:
        raise ValueError("Incomplete restore job history")


def _validated_restores(
    jobs: Iterator[dict],
    volumes: dict[str, "Volume"],
    scoped_arn: str | None,
    account: str,
    plan_prefix: str,
    cutoff: datetime,
    now: datetime,
) -> dict[str, ValidatedRestore | None]:
    """Keep one successful test per volume, independently of page order."""
    results: dict[str, ValidatedRestore | None] = {}
    unlinked: dict[str, datetime] = {}
    for job in jobs:
        # Only the protected-resource API establishes a source when it is absent.
        arn = job.get("SourceResourceArn", scoped_arn)
        if scoped_arn and arn != scoped_arn:
            raise ValueError("Conflicting protected resource")
        if arn not in volumes or (arn in results and results[arn] is None):
            continue

        plan = (job.get("CreatedBy") or {}).get("RestoreTestingPlanArn")
        validation = job.get("ValidationStatus")
        if not plan and validation is None:
            continue  # Ordinary restore
        status = job.get("Status")
        if status in ("RUNNING", "PENDING", "ABORTED", "FAILED"):
            continue
        completed = job.get("CompletionDate")
        if (
            not isinstance(completed, datetime)
            or completed.utcoffset() is None
            or completed > now
        ):
            results[arn] = None
            continue
        if completed < cutoff:
            continue
        if not plan:
            # A validation without a plan cannot be treated as a manual restore.
            unlinked[arn] = max(completed, unlinked.get(arn, completed))
            continue
        job_id = job.get("RestoreJobId")
        if (
            status != "COMPLETED"
            or not job_id
            or not plan.startswith(plan_prefix)
            or plan == plan_prefix
            or job.get("AccountId", account) != account
            or job.get("ResourceType", "EBS") != "EBS"
        ):
            results[arn] = None
            continue
        if validation == "SUCCESSFUL":
            test = ValidatedRestore(completed, job_id, plan)
            previous = results.get(arn)
            if previous is None or test > previous:
                results[arn] = test

    for arn, completed in unlinked.items():
        success = results.get(arn)
        if success is None or completed >= success.completed_at:
            results[arn] = None
    return results


def get_ebs_restore_tests(
    backup: "Backup",
    region: str,
    volumes: dict[str, "Volume"],
    now: datetime,
    days: int,
) -> dict[str, ValidatedRestore | None] | None:
    """Read a Region once. None means unreadable, {} means no qualifying jobs.

    A None value for an individual ARN marks inconclusive evidence for that
    volume. Even a complete set of pages cannot prove historical retention.
    """
    account = backup.audited_account
    partition = backup.audited_partition
    cutoff = now - timedelta(days=days)
    scoped_arn = (
        next(iter(volumes)) if backup.audit_resources and len(volumes) == 1 else None
    )
    action = (
        "backup:ListRestoreJobsByProtectedResource"
        if scoped_arn
        else "backup:ListRestoreJobs"
    )
    try:
        for arn, volume in volumes.items():
            if (
                volume.region != region
                or not volume.id.startswith("vol-")
                or arn != volume.arn
                or arn != f"arn:{partition}:ec2:{region}:{account}:volume/{volume.id}"
            ):
                raise ValueError("Volume scope mismatch")
        client = backup.regional_clients[region]
        if scoped_arn:
            pages = client.get_paginator(
                "list_restore_jobs_by_protected_resource"
            ).paginate(ResourceArn=scoped_arn, ByStatus="COMPLETED", MaxResults=1000)
        else:
            # ByCompleteAfter is exclusive. Check the exact inclusive cutoff locally.
            pages = client.get_paginator("list_restore_jobs").paginate(
                ByResourceType="EBS",
                ByStatus="COMPLETED",
                ByCompleteAfter=cutoff - timedelta(seconds=1),
                MaxResults=1000,
            )
        tests = _validated_restores(
            _restore_jobs(pages),
            volumes,
            scoped_arn,
            account,
            f"arn:{partition}:backup:{region}:{account}:restore-testing-plan:",
            cutoff,
            now,
        )
    except Exception as error:
        reason = type(error).__name__
        if isinstance(error, ClientError):
            reason = error.response.get("Error", {}).get("Code", reason)
        elif isinstance(error, ValueError):
            reason = str(error)
        logger.warning(
            "Cannot read EBS restore tests in %s with %s (%s). Skipping %d volumes.",
            region,
            action,
            reason,
            len(volumes),
        )
        return None
    ambiguous = sum(test is None for test in tests.values())
    if ambiguous:
        logger.warning(
            "Skipping %d EBS volumes in %s with incomplete or conflicting restore test identity, plan or completion data.",
            ambiguous,
            region,
        )
    if len(tests) < len(volumes):
        logger.info(
            "No attributable, successfully validated restore test within %d days for %d EBS volumes in %s. AWS Backup history may be incomplete.",
            days,
            len(volumes) - len(tests),
            region,
        )
    return tests
