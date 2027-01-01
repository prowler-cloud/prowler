from types import SimpleNamespace
from unittest.mock import patch

import pytest
from moto import mock_aws

from prowler.lib.check.models import Check_Report_AWS
from prowler.providers.aws.services.cloudtrail.cloudtrail_service import Trail
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_MODULE = "prowler.providers.aws.services.cloudtrail.cloudtrail_s3_log_delivery_no_errors.cloudtrail_s3_log_delivery_no_errors"


@mock_aws
def _run_check(trails: dict[str, Trail] | None) -> list[Check_Report_AWS]:
    """Execute the check against the supplied CloudTrail inventory."""
    with (
        patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_US_EAST_1]),
        ),
        patch(f"{CHECK_MODULE}.cloudtrail_client", new=SimpleNamespace(trails=trails)),
    ):
        from prowler.providers.aws.services.cloudtrail.cloudtrail_s3_log_delivery_no_errors.cloudtrail_s3_log_delivery_no_errors import (
            cloudtrail_s3_log_delivery_no_errors,
        )

        return cloudtrail_s3_log_delivery_no_errors().execute()


def test_delivery_error_in_audited_region() -> None:
    """A multi-Region trail reports the Region that returned the error."""
    arn = f"arn:aws:cloudtrail:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:trail/audit"
    trail = Trail(
        name="audit",
        arn=arn,
        region=AWS_REGION_US_EAST_1,
        home_region=AWS_REGION_EU_WEST_1,
        is_multiregion=True,
        is_logging=True,
        has_s3_delivery_error=True,
        tags=[{"Key": "Environment", "Value": "prod"}],
    )

    findings = _run_check({arn: trail})

    assert len(findings) == 1
    report = findings[0]
    assert report.status == "FAIL"
    assert report.status_extended == (
        "CloudTrail reports an S3 log delivery error for trail audit in us-east-1."
    )
    assert report.resource_id == trail.name
    assert report.resource_arn == arn
    assert report.region == AWS_REGION_US_EAST_1
    assert report.resource_tags == trail.tags


def test_trails_are_evaluated_independently() -> None:
    """An unreadable or stopped trail must not mask other trails' results."""
    region = AWS_REGION_US_EAST_1
    prefix = f"arn:aws:cloudtrail:{region}:{AWS_ACCOUNT_NUMBER}:trail/"
    trails = {}
    for name, logging, delivery_error, status_error in (
        ("denied", False, None, "ClientError"),
        ("unknown", True, None, None),
        ("stopped", False, True, None),
        ("healthy", True, False, None),
        ("error", True, True, None),
    ):
        arn = prefix + name
        trails[arn] = Trail(
            name=name,
            arn=arn,
            region=region,
            home_region=region,
            is_logging=logging,
            has_s3_delivery_error=delivery_error,
            status_error=status_error,
        )

    findings = _run_check(trails)

    assert len(findings) == 2
    by_name = {report.resource_id: report for report in findings}
    assert by_name["error"].status == "FAIL"
    assert by_name["healthy"].status == "PASS"
    assert by_name["healthy"].status_extended == (
        "CloudTrail reports no S3 log delivery error for trail healthy in us-east-1."
    )


@pytest.mark.parametrize(
    "trails",
    [None, {}, {"placeholder": Trail(region=AWS_REGION_US_EAST_1)}],
)
def test_no_trails(trails: dict[str, Trail] | None) -> None:
    """Skip unavailable inventories and the collector's empty Region placeholders."""
    assert _run_check(trails) == []
