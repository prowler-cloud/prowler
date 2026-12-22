import sys
from datetime import datetime, timedelta, timezone
from logging import WARNING
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from prowler.providers.aws.services.ec2.ec2_service import Volume

CHECK = "ec2_ebs_volume_restore_testing_validated"
ENABLED = "aws_backup_ebs_restore_testing_enabled"
DAYS = "aws_backup_ebs_restore_testing_days"
SERVICES = "prowler.providers.aws.services"
REGION = "us-east-1"
PLAN = "arn:aws:backup:us-east-1:123456789012:restore-testing-plan:monthly-1234"


def volume(number, region=REGION):
    name = f"vol-{number:017x}"
    return Volume(
        id=name,
        arn=f"arn:aws:ec2:{region}:123456789012:volume/{name}",
        region=region,
        encrypted=True,
    )


@pytest.fixture
def run():
    provider = SimpleNamespace(
        audit_config={ENABLED: True},
        audit_metadata=SimpleNamespace(expected_checks=[CHECK]),
        resource_filter_requested=False,
        audit_resources=[],
    )
    ec2 = SimpleNamespace(volumes=[volume(1)])
    client = MagicMock()
    backup = SimpleNamespace(
        audited_partition="aws",
        audited_account="123456789012",
        audit_resources=[],
        regional_clients={REGION: client},
    )
    paginate = client.get_paginator.return_value.paginate
    paginate.return_value = [{"RestoreJobs": []}]

    def execute():
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=provider,
            ),
            patch.dict(
                sys.modules,
                {
                    f"{SERVICES}.ec2.ec2_client": SimpleNamespace(ec2_client=ec2),
                    f"{SERVICES}.backup.backup_client": SimpleNamespace(
                        backup_client=backup
                    ),
                },
            ),
        ):
            from prowler.providers.aws.services.ec2.ec2_ebs_volume_restore_testing_validated.ec2_ebs_volume_restore_testing_validated import (
                ec2_ebs_volume_restore_testing_validated,
            )

            return ec2_ebs_volume_restore_testing_validated().execute()

    return SimpleNamespace(
        provider=provider,
        ec2=ec2,
        backup=backup,
        client=client,
        paginate=paginate,
        execute=execute,
    )


def job(number=1, age=20, **overrides):
    return {
        "RestoreJobId": f"job-{number}-{age}",
        "CompletionDate": datetime.now(timezone.utc) - timedelta(days=age),
        "SourceResourceArn": volume(number).arn,
        "CreatedBy": {"RestoreTestingPlanArn": PLAN},
        "Status": "COMPLETED",
        "ValidationStatus": "SUCCESSFUL",
        **overrides,
    }


@pytest.mark.parametrize("reverse", [False, True])
def test_success_anywhere_in_window_across_pages(run, reverse):
    run.ec2.volumes = [volume(i) for i in (1, 2, 3, 1)]
    success = job()
    pages = [
        [success, job(2, ValidationStatus="TIMED_OUT")],
        [job(age=3, ValidationStatus="FAILED"), job(4)],
    ]
    if reverse:
        pages.reverse()
    run.paginate.return_value = [
        {"RestoreJobs": pages[0], "NextToken": "more"},
        {"RestoreJobs": pages[1]},
    ]
    (passed,) = run.execute()
    assert passed.status == "PASS"
    assert passed.resource_id == volume(1).id
    assert passed.resource_arn == volume(1).arn
    assert passed.region == REGION
    assert passed.status_extended == (
        f"EBS volume {volume(1).id} has AWS Backup restore test job-1-20 "
        "with successful validation within 35 days."
    )
    assert passed.raw == {
        "restore_job_id": "job-1-20",
        "restore_testing_plan_arn": PLAN,
        "completion_date": success["CompletionDate"].isoformat(),
        "status": "COMPLETED",
        "validation_status": "SUCCESSFUL",
    }
    run.client.get_paginator.assert_called_once_with("list_restore_jobs")
    run.paginate.assert_called_once()


@pytest.mark.parametrize(
    ("status", "validation"),
    [
        ("COMPLETED", "FAILED"),
        ("COMPLETED", "TIMED_OUT"),
        ("FAILED", None),
        ("ABORTED", None),
        ("COMPLETED", None),
        ("COMPLETED", "VALIDATING"),
        ("COMPLETED", "UNKNOWN"),
        ("FAILED", "SUCCESSFUL"),
    ],
)
def test_no_negative_finding_without_history_guarantee(run, status, validation):
    row = job(Status=status)
    if validation is None:
        del row["ValidationStatus"]
    else:
        row["ValidationStatus"] = validation
    run.paginate.return_value = [{"RestoreJobs": [row]}]
    assert run.execute() == []


@pytest.mark.parametrize("validation", ["SUCCESSFUL", "FAILED", "VALIDATING"])
@pytest.mark.parametrize("reverse", [True, False])
def test_unattributed_recent_validation_never_falls_back_to_old_outcome(
    run, validation, reverse
):
    old = job(ValidationStatus="FAILED" if validation == "SUCCESSFUL" else "SUCCESSFUL")
    new = job(age=3, ValidationStatus=validation)
    del new["CreatedBy"]
    rows = [new, old] if reverse else [old, new]
    run.paginate.return_value = [{"RestoreJobs": rows}]
    assert run.execute() == []


@pytest.mark.parametrize("denied", [True, False])
def test_large_inventory_uses_one_regional_lookup(run, denied, caplog):
    from botocore.exceptions import ClientError

    run.ec2.volumes = [volume(i) for i in range(1000)]
    if denied:
        run.paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "sensitive"}},
            "ListRestoreJobs",
        )
    with caplog.at_level(WARNING):
        assert run.execute() == []
    run.client.get_paginator.assert_called_once_with("list_restore_jobs")
    run.paginate.assert_called_once()
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.module == "ebs_restore_testing" and record.levelno == WARNING
    ]
    if denied:
        assert len(warnings) == 1
        assert "backup:ListRestoreJobs" in warnings[0]
        assert "AccessDeniedException" in warnings[0]
        assert "sensitive" not in caplog.text
    else:
        assert not warnings


def test_unavailable_region_does_not_hide_other_results(run):
    other = "eu-west-1"
    run.ec2.volumes = [volume(1, other), volume(1)]
    run.paginate.return_value = [{"RestoreJobs": [job()]}]
    (finding,) = run.execute()
    assert finding.resource_arn == volume(1).arn
    assert finding.status == "PASS"


@pytest.mark.parametrize(
    "case", ["disabled", "unselected", "no-match", "empty", "invalid"]
)
def test_no_lookup_outside_opted_in_inventory(run, case):
    if case == "disabled":
        run.provider.audit_config = {}
    if case == "invalid":
        run.provider.audit_config = {ENABLED: "true"}
    if case == "unselected":
        run.provider.audit_metadata.expected_checks = [
            "backup_recovery_point_encrypted"
        ]
    if case == "no-match":
        run.provider.resource_filter_requested = True
    if case == "empty":
        run.ec2.volumes = []
    assert run.execute() == []
    run.client.get_paginator.assert_not_called()


@pytest.mark.parametrize(
    ("days", "expected"), [(1, 1), (365, 365), ("7", 35), (False, 35), (366, 35)]
)
def test_window_and_duplicate_volume(run, days, expected):
    run.provider.audit_config[DAYS] = days
    run.ec2.volumes *= 2
    before = datetime.now(timezone.utc) - timedelta(days=expected, seconds=1)
    assert run.execute() == []
    run.paginate.assert_called_once()
    cutoff = run.paginate.call_args.kwargs["ByCompleteAfter"]
    assert (
        before
        <= cutoff
        <= datetime.now(timezone.utc) - timedelta(days=expected, seconds=1)
    )


def test_scoped_sdk_scan(monkeypatch):
    """Scan an ARN-filtered Moto inventory with real regional Backup pagination."""
    import boto3
    from botocore.stub import Stubber
    from moto import mock_aws

    from prowler.lib.scan.scan import Scan
    from prowler.providers.aws.aws_provider import AwsProvider
    from prowler.providers.common.provider import Provider

    monkeypatch.setattr(Provider, "_global", None)
    for service in ("ec2", "backup"):
        module = f"{SERVICES}.{service}.{service}_client"
        monkeypatch.setitem(sys.modules, module, None)
        monkeypatch.delitem(sys.modules, module)

    with mock_aws():
        ec2 = boto3.client("ec2", region_name=REGION)
        created = ec2.create_volume(AvailabilityZone=REGION + "a", Size=1)
        ec2.create_volume(AvailabilityZone=REGION + "b", Size=2)
        account = boto3.client("sts").get_caller_identity()["Account"]
        arn = f"arn:aws:ec2:{REGION}:{account}:volume/{created['VolumeId']}"
        provider = AwsProvider(
            regions={REGION},
            resource_arn=[arn],
            config_content={ENABLED: True, DAYS: 7},
        )
        backup = boto3.client("backup", region_name=REGION)
        backup.region = REGION
        generate = provider.generate_regional_clients

        def regional_clients(service):
            return {REGION: backup} if service == "backup" else generate(service)

        monkeypatch.setattr(provider, "generate_regional_clients", regional_clients)
        with Stubber(backup) as stub:
            stub.add_response("list_backup_vaults", {"BackupVaultList": []}, {})
            stub.add_response("list_backup_plans", {"BackupPlansList": []}, {})
            stub.add_response("list_report_plans", {"ReportPlans": []}, {})
            response = {
                "RestoreJobId": "job-1",
                "CreatedBy": {
                    "RestoreTestingPlanArn": PLAN.replace("123456789012", account)
                },
                "CompletionDate": datetime.now(timezone.utc),
                "Status": "COMPLETED",
                "ValidationStatus": "SUCCESSFUL",
            }
            stub.add_response(
                "list_restore_jobs_by_protected_resource",
                {"RestoreJobs": [response]},
                {"ResourceArn": arn, "ByStatus": "COMPLETED", "MaxResults": 1000},
            )
            scan = Scan(provider, checks=[CHECK])
            (finding,) = [finding for _, batch in scan.scan() for finding in batch]
            stub.assert_no_pending_responses()
        assert finding.status.value == "PASS"
        assert finding.resource_uid == arn
        assert finding.raw["restore_job_id"] == "job-1"
        assert "within 7 days" in finding.status_extended
