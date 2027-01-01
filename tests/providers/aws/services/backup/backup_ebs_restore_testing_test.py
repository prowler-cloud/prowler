from datetime import datetime, timedelta, timezone
from logging import WARNING
from types import SimpleNamespace
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.stub import Stubber

from prowler.providers.aws.services.ec2.ec2_service import Volume

NOW = datetime(2026, 1, 20, tzinfo=timezone.utc)
ACCOUNT = "123456789012"
REGION = "us-east-1"
ARN = f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/vol-0123456789abcdef0"
PLAN = f"arn:aws:backup:{REGION}:{ACCOUNT}:restore-testing-plan:monthly-1234"
VOLUME = Volume(id=ARN.split("/")[-1], arn=ARN, region=REGION, encrypted=True)
API = "list_restore_jobs"
PARAMS = {
    "ByResourceType": "EBS",
    "ByStatus": "COMPLETED",
    "ByCompleteAfter": NOW - timedelta(days=35, seconds=1),
    "MaxResults": 1000,
}
SCOPED_API = "list_restore_jobs_by_protected_resource"
SCOPED_PARAMS = {"ResourceArn": ARN, "ByStatus": "COMPLETED", "MaxResults": 1000}


def job(**overrides):
    """Return a modeled AWS Backup restore test for this volume."""
    return {
        "AccountId": ACCOUNT,
        "ResourceType": "EBS",
        "SourceResourceArn": ARN,
        "RestoreJobId": "job-1",
        "CreatedBy": {"RestoreTestingPlanArn": PLAN},
        "CompletionDate": NOW - timedelta(days=1),
        "Status": "COMPLETED",
        "ValidationStatus": "SUCCESSFUL",
        **overrides,
    }


@pytest.fixture
def service():
    client = boto3.client("backup", region_name=REGION)
    return SimpleNamespace(
        audited_account=ACCOUNT,
        audited_partition="aws",
        audit_resources=[],
        regional_clients={REGION: client},
    )


@pytest.fixture
def stub(service):
    """Check the actual paginator, AWS request parameters and response models."""
    with Stubber(service.regional_clients[REGION]) as stubber:
        yield stubber
        stubber.assert_no_pending_responses()


def read(service):
    from prowler.providers.aws.services.backup.ebs_restore_testing import (
        get_ebs_restore_tests,
    )

    return get_ebs_restore_tests(service, REGION, {ARN: VOLUME}, NOW, 35)


@pytest.mark.parametrize("days", [0, 35])
def test_inclusive_boundaries_and_optional_scoped_source(service, stub, days):
    service.audit_resources = [ARN]
    evidence = job(CompletionDate=NOW - timedelta(days=days))
    del evidence["SourceResourceArn"]
    stub.add_response(SCOPED_API, {"RestoreJobs": [evidence]}, SCOPED_PARAMS)
    assert read(service)[ARN].job_id == "job-1"


def test_regional_results_require_exact_source_arn(service, stub):
    no_source = job(CreatedResourceArn=ARN)
    del no_source["SourceResourceArn"]
    stub.add_response(
        API, {"RestoreJobs": [no_source, job(SourceResourceArn=ARN + "1")]}, PARAMS
    )
    assert read(service) == {}


def test_conflicting_scoped_source_is_not_evidence(service, stub):
    service.audit_resources = [ARN]
    stub.add_response(
        SCOPED_API,
        {"RestoreJobs": [job(), job(SourceResourceArn=ARN + "1")]},
        SCOPED_PARAMS,
    )
    assert read(service) is None


@pytest.mark.parametrize(
    "jobs",
    [
        [],
        [job(Status="RUNNING")],
        [job(Status="PENDING")],
        [job(CompletionDate=NOW - timedelta(days=35, microseconds=1))],
        [job(ValidationStatus="TIMED_OUT")],
    ],
)
def test_no_qualifying_evidence_is_an_empty_result(service, stub, jobs):
    stub.add_response(API, {"RestoreJobs": jobs}, PARAMS)
    assert read(service) == {}


@pytest.mark.parametrize(
    "wrong",
    [
        {"AccountId": "999999999999"},
        {"ResourceType": "EC2"},
        {"CreatedBy": {"RestoreTestingPlanArn": PLAN.replace(REGION, "us-west-1")}},
        {
            "CreatedBy": {
                "RestoreTestingPlanArn": PLAN.replace("arn:aws:", "arn:aws-cn:")
            }
        },
        {"CreatedBy": {"RestoreTestingPlanArn": PLAN.replace(ACCOUNT, "999999999999")}},
        {"CreatedBy": {"RestoreTestingPlanArn": PLAN.rsplit(":", 1)[0] + ":"}},
        {"RestoreJobId": ""},
        {"CompletionDate": NOW + timedelta(seconds=1)},
        {"CompletionDate": NOW.replace(tzinfo=None)},
        {"Status": "UNKNOWN"},
        {"CreatedBy": {}},
    ],
)
def test_inconsistent_evidence_is_distinct_from_empty(service, stub, wrong):
    stub.add_response(API, {"RestoreJobs": [job(), job(**wrong)]}, PARAMS)
    assert read(service) == {ARN: None}


def test_latest_success_in_unsorted_pages_with_older_unlinked_job(service, stub):
    stub.add_response(
        API, {"RestoreJobs": [job(), job(CreatedBy={})], "NextToken": "next"}, PARAMS
    )
    manual = job(RestoreJobId="manual", CompletionDate=NOW)
    del manual["CreatedBy"], manual["ValidationStatus"]
    stub.add_response(
        API,
        {"RestoreJobs": [job(RestoreJobId="job-2", CompletionDate=NOW), job(), manual]},
        {**PARAMS, "NextToken": "next"},
    )
    assert read(service)[ARN].job_id == "job-2"


@pytest.mark.parametrize("reverse", [True, False])
def test_distinct_simultaneous_jobs_have_stable_evidence(service, stub, reverse):
    rows = [
        job(),
        job(RestoreJobId="job-2"),
        job(RestoreJobId="job-3", ValidationStatus="FAILED"),
    ]
    stub.add_response(API, {"RestoreJobs": rows[::-1] if reverse else rows}, PARAMS)
    assert read(service)[ARN].job_id == "job-2"


@pytest.mark.parametrize(
    "error",
    ["AccessDeniedException", "ResourceNotFoundException", "ThrottlingException"],
)
@pytest.mark.parametrize("scoped", [True, False])
def test_late_error_discards_partial_success(service, stub, error, scoped, caplog):
    api, params = API, PARAMS
    if scoped:
        service.audit_resources = [ARN]
        api, params = SCOPED_API, SCOPED_PARAMS
    stub.add_response(api, {"RestoreJobs": [job()], "NextToken": "more"}, params)
    stub.add_client_error(
        api, service_error_code=error, expected_params={**params, "NextToken": "more"}
    )
    with caplog.at_level(WARNING):
        assert read(service) is None
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.module == "ebs_restore_testing" and record.levelno == WARNING
    ]
    assert len(warnings) == 1
    assert error in warnings[0]
    assert REGION in warnings[0]


@pytest.mark.parametrize(
    "pages",
    [
        [],
        [{}],
        [{"RestoreJobs": [job()], "NextToken": "lost"}],
        [{"RestoreJobs": [job()], "NextToken": "same"}] * 2,
        [{"RestoreJobs": [job()], "NextToken": 42}],
        [{"RestoreJobs": [None]}],
    ],
)
def test_missing_or_incomplete_pages(service, pages):
    client = MagicMock()
    service.regional_clients[REGION] = client
    client.get_paginator.return_value.paginate.return_value = pages
    assert read(service) is None


def test_wrong_account_skips_api(service):
    client = MagicMock()
    service.audited_account = "999999999999"
    service.regional_clients[REGION] = client
    assert read(service) is None
    client.get_paginator.assert_not_called()
