import sys
from unittest import mock

import pytest

from prowler.providers.aws.services.cloudfront.cloudfront_service import (
    CacheBehavior,
    Distribution,
    ResponseHeadersPolicy,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

DISTRIBUTION_ID = "E27LVI50CSW06W"
DISTRIBUTION_ARN = (
    f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
)
SECURE_POLICY_ID = "67f7725c-6f97-4210-82d7-5512b31e9d03"
PARTIAL_POLICY_ID = "11111111-2222-3333-4444-555555555555"
UNKNOWN_POLICY_ID = "99999999-9999-9999-9999-999999999999"
SHORT_HSTS_POLICY_ID = "22222222-3333-4444-5555-666666666666"

CHECK_MODULE = "prowler.providers.aws.services.cloudfront.cloudfront_distributions_security_headers_enforced.cloudfront_distributions_security_headers_enforced"
CLIENT_MODULE = "prowler.providers.aws.services.cloudfront.cloudfront_client"

POLICIES = {
    SECURE_POLICY_ID: ResponseHeadersPolicy(
        id=SECURE_POLICY_ID,
        name="Managed-SecurityHeadersPolicy",
        strict_transport_security=True,
        strict_transport_security_max_age=31536000,
        content_type_options=True,
        frame_options=True,
    ),
    SHORT_HSTS_POLICY_ID: ResponseHeadersPolicy(
        id=SHORT_HSTS_POLICY_ID,
        name="short-hsts",
        strict_transport_security=True,
        strict_transport_security_max_age=300,
        content_type_options=True,
        frame_options=True,
    ),
    PARTIAL_POLICY_ID: ResponseHeadersPolicy(
        id=PARTIAL_POLICY_ID,
        name="nosniff-only",
        content_type_options=True,
    ),
}


def _clear_cloudfront_modules():
    sys.modules.pop(CHECK_MODULE, None)
    sys.modules.pop(CLIENT_MODULE, None)


def _distribution(cache_behaviors):
    return Distribution(
        arn=DISTRIBUTION_ARN,
        id=DISTRIBUTION_ID,
        region=AWS_REGION_US_EAST_1,
        origins=[],
        cache_behaviors=cache_behaviors,
    )


def _run_check(distributions, policies=None, audit_config=None):
    cloudfront_client = mock.MagicMock()
    cloudfront_client.audit_config = audit_config or {}
    cloudfront_client.distributions = distributions
    cloudfront_client.response_headers_policies = (
        POLICIES if policies is None else policies
    )
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    _clear_cloudfront_modules()

    try:
        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.cloudfront.cloudfront_service.CloudFront",
                return_value=cloudfront_client,
            ),
        ):
            from prowler.providers.aws.services.cloudfront.cloudfront_distributions_security_headers_enforced.cloudfront_distributions_security_headers_enforced import (
                cloudfront_distributions_security_headers_enforced,
            )

            check = cloudfront_distributions_security_headers_enforced()
            return check.execute()
    finally:
        _clear_cloudfront_modules()


class Test_cloudfront_distributions_security_headers_enforced:
    def test_no_distributions(self):
        result = _run_check({})
        assert len(result) == 0

    def test_all_behaviors_secure_pass(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SECURE_POLICY_ID,
                ),
                CacheBehavior(
                    path_pattern="/api/*",
                    response_headers_policy_id=SECURE_POLICY_ID,
                ),
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"CloudFront Distribution {DISTRIBUTION_ID} enforces Strict-Transport-Security, X-Content-Type-Options and X-Frame-Options on all cache behaviors, with a Strict-Transport-Security max-age of at least 31536000 seconds."
        )
        assert result[0].resource_id == DISTRIBUTION_ID
        assert result[0].resource_arn == DISTRIBUTION_ARN
        assert result[0].region == AWS_REGION_US_EAST_1

    def test_default_behavior_without_policy_fails(self):
        distribution = _distribution([CacheBehavior(path_pattern="Default (*)")])
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"CloudFront Distribution {DISTRIBUTION_ID} does not enforce security headers on all cache behaviors: default cache behavior has no response headers policy."
        )

    def test_partial_policy_fails_listing_missing_headers(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=PARTIAL_POLICY_ID,
                )
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            "default cache behavior is missing Strict-Transport-Security, X-Frame-Options"
            in result[0].status_extended
        )

    def test_additional_behavior_without_policy_fails(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SECURE_POLICY_ID,
                ),
                CacheBehavior(path_pattern="/static/*"),
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"CloudFront Distribution {DISTRIBUTION_ID} does not enforce security headers on all cache behaviors: cache behavior /static/* has no response headers policy."
        )

    def test_multiple_issues_reported_together(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=PARTIAL_POLICY_ID,
                ),
                CacheBehavior(path_pattern="/api/*"),
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert result[0].status == "FAIL"
        assert "default cache behavior is missing" in result[0].status_extended
        assert (
            "cache behavior /api/* has no response headers policy"
            in result[0].status_extended
        )

    def test_unretrievable_policy_fails(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=UNKNOWN_POLICY_ID,
                )
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert result[0].status == "FAIL"
        assert (
            f"response headers policy {UNKNOWN_POLICY_ID} could not be retrieved"
            in result[0].status_extended
        )

    def test_distribution_without_cache_behaviors_fails(self):
        result = _run_check({DISTRIBUTION_ID: _distribution([])})

        assert result[0].status == "FAIL"
        assert (
            "default cache behavior has no response headers policy"
            in result[0].status_extended
        )

    def test_hsts_max_age_below_default_minimum_fails(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SHORT_HSTS_POLICY_ID,
                )
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"CloudFront Distribution {DISTRIBUTION_ID} does not enforce security headers on all cache behaviors: default cache behavior has Strict-Transport-Security max-age 300, below the minimum 31536000."
        )

    def test_hsts_max_age_equal_to_minimum_passes(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SECURE_POLICY_ID,
                )
            ]
        )
        result = _run_check(
            {DISTRIBUTION_ID: distribution},
            audit_config={"cloudfront_min_hsts_max_age": 31536000},
        )

        assert result[0].status == "PASS"

    def test_hsts_max_age_above_custom_minimum_passes(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SHORT_HSTS_POLICY_ID,
                )
            ]
        )
        result = _run_check(
            {DISTRIBUTION_ID: distribution},
            audit_config={"cloudfront_min_hsts_max_age": 60},
        )

        assert result[0].status == "PASS"
        assert (
            "Strict-Transport-Security max-age of at least 60 seconds"
            in result[0].status_extended
        )

    def test_hsts_max_age_below_custom_minimum_fails(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SECURE_POLICY_ID,
                )
            ]
        )
        result = _run_check(
            {DISTRIBUTION_ID: distribution},
            audit_config={"cloudfront_min_hsts_max_age": 63072000},
        )

        assert result[0].status == "FAIL"
        assert (
            "default cache behavior has Strict-Transport-Security max-age 31536000, below the minimum 63072000"
            in result[0].status_extended
        )

    def test_missing_hsts_does_not_report_max_age(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=PARTIAL_POLICY_ID,
                )
            ]
        )
        result = _run_check({DISTRIBUTION_ID: distribution})

        assert result[0].status == "FAIL"
        assert "max-age" not in result[0].status_extended

    def test_null_minimum_falls_back_to_default(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SHORT_HSTS_POLICY_ID,
                )
            ]
        )
        result = _run_check(
            {DISTRIBUTION_ID: distribution},
            audit_config={"cloudfront_min_hsts_max_age": None},
        )

        assert result[0].status == "FAIL"
        assert (
            "default cache behavior has Strict-Transport-Security max-age 300, below the minimum 31536000"
            in result[0].status_extended
        )

    def test_numeric_string_minimum_is_converted(self):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SHORT_HSTS_POLICY_ID,
                )
            ]
        )
        result = _run_check(
            {DISTRIBUTION_ID: distribution},
            audit_config={"cloudfront_min_hsts_max_age": "60"},
        )

        assert result[0].status == "PASS"
        assert (
            "Strict-Transport-Security max-age of at least 60 seconds"
            in result[0].status_extended
        )

    @pytest.mark.parametrize(
        "value",
        [
            True,
            False,
            "one-year",
            0,
            -1,
            [],
            {},
            float("inf"),
            float("-inf"),
            float("nan"),
        ],
    )
    def test_invalid_minimum_falls_back_to_default(self, value):
        distribution = _distribution(
            [
                CacheBehavior(
                    path_pattern="Default (*)",
                    response_headers_policy_id=SHORT_HSTS_POLICY_ID,
                )
            ]
        )
        result = _run_check(
            {DISTRIBUTION_ID: distribution},
            audit_config={"cloudfront_min_hsts_max_age": value},
        )

        assert result[0].status == "FAIL"
        assert (
            "default cache behavior has Strict-Transport-Security max-age 300, below the minimum 31536000"
            in result[0].status_extended
        )
