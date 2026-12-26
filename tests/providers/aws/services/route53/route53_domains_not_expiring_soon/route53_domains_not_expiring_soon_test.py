from datetime import datetime, timedelta, timezone
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from freezegun import freeze_time
from moto import mock_aws

from prowler.lib.check.models import Check_Report_AWS
from prowler.providers.aws.services.route53.route53_service import Domain
from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

CHECK_MODULE = "prowler.providers.aws.services.route53.route53_domains_not_expiring_soon.route53_domains_not_expiring_soon"
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


def _domain(name: str, auto_renew: bool | None, expiry: datetime | None) -> Domain:
    """Build a Route 53 registration with the given renewal details."""
    return Domain(
        name=name,
        arn=f"arn:aws:route53:::domain/{name}",
        region=AWS_REGION_US_EAST_1,
        auto_renew=auto_renew,
        expiry=expiry,
    )


@mock_aws
@freeze_time(NOW)
def _run_check(*domains: Domain) -> list[Check_Report_AWS]:
    """Run against a fixed inventory and clock."""
    client = SimpleNamespace(domains={domain.name: domain for domain in domains})
    with (
        patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_US_EAST_1]),
        ),
        # Restore the import cache so sibling checks can initialize their own client.
        patch.dict("sys.modules"),
    ):
        module = import_module(CHECK_MODULE)
        with patch.object(module, "route53domains_client", client):
            return module.route53_domains_not_expiring_soon().execute()


def test_auto_renew_disabled_at_first_reminder() -> None:
    """The 45-day warning includes the exact reminder boundary."""
    domain = _domain("example.com", False, NOW + timedelta(days=45))
    domain.tags = [{"Key": "Environment", "Value": "prod"}]

    (report,) = _run_check(domain)

    assert report.status == "FAIL"
    assert report.status_extended == (
        "Route 53 domain example.com expires on 2030-02-15 at 00:00:00 UTC. "
        "Automatic renewal is disabled."
    )
    assert report.resource_id == domain.name
    assert report.resource_arn == domain.arn
    assert report.region == domain.region
    assert report.resource_tags == domain.tags


@pytest.mark.parametrize(
    "auto_renew,remaining,expected",
    [
        (False, timedelta(days=45, seconds=1), "PASS"),
        (False, timedelta(days=30), "FAIL"),
        (True, timedelta(days=30), "PASS"),
        (True, timedelta(days=7, seconds=1), "PASS"),
        (True, timedelta(days=7), "FAIL"),
        (None, timedelta(days=7), "FAIL"),
        (False, timedelta(days=1), "FAIL"),
    ],
)
def test_renewal_windows(
    auto_renew: bool | None, remaining: timedelta, expected: str
) -> None:
    """Only the final week warrants a warning regardless of renewal settings."""
    domain = _domain("example.org", auto_renew, NOW + remaining)

    (report,) = _run_check(domain)

    assert report.status == expected
    if auto_renew is None:
        assert "Automatic renewal status is unknown." in report.status_extended


@pytest.mark.parametrize(
    "expiry,expected_utc",
    [
        (NOW.astimezone(timezone(timedelta(hours=9))), "2030-01-01 at 00:00:00"),
        (datetime(2029, 12, 31, 23, 59, 59), "2029-12-31 at 23:59:59"),
    ],
)
def test_expired_registration(expiry: datetime, expected_utc: str) -> None:
    """Report the exact UTC expiration even when auto-renewal is enabled."""
    domain = _domain("example.net", True, expiry)
    (report,) = _run_check(domain)

    assert report.status == "FAIL"
    assert report.status_extended == (
        f"Route 53 domain example.net expired on {expected_utc} UTC. "
        "Automatic renewal is enabled."
    )


def test_no_domains() -> None:
    """An empty domain inventory has no findings."""
    assert _run_check() == []


def test_incomplete_domains_do_not_mask_other_findings() -> None:
    """Skip missing dates and unknown renewal settings outside the final week."""
    findings = _run_check(
        _domain("unknown.com", None, NOW + timedelta(days=20)),
        _domain("example.com", True, NOW + timedelta(days=40)),
        _domain("missing.com", False, None),
        _domain("example.org", False, NOW + timedelta(days=40)),
    )

    assert sorted((r.resource_id, r.status) for r in findings) == [
        ("example.com", "PASS"),
        ("example.org", "FAIL"),
    ]
