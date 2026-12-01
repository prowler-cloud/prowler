from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.cloudfront.cloudfront_client import (
    cloudfront_client,
)
from prowler.providers.aws.services.cloudfront.cloudfront_service import (
    DEFAULT_PATH_PATTERN,
    CacheBehavior,
)

# One year, as recommended by the OWASP HTTP Headers Cheat Sheet and required
# for HSTS preload lists.
CLOUDFRONT_MIN_HSTS_MAX_AGE_DEFAULT = 31536000


def _resolve_min_hsts_max_age(value) -> int:
    """Return the configured minimum HSTS max-age as a positive integer.

    The configuration file is validated by the AWS provider schema, but a
    config passed directly to the SDK (``config_content``) is not. Booleans,
    missing, non-numeric and non-positive values fall back to the default, and
    numeric strings such as ``"31536000"`` are converted.

    Args:
        value: Raw ``cloudfront_min_hsts_max_age`` value from ``audit_config``.

    Returns:
        The minimum max-age in seconds.
    """
    if isinstance(value, bool):
        return CLOUDFRONT_MIN_HSTS_MAX_AGE_DEFAULT
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        return CLOUDFRONT_MIN_HSTS_MAX_AGE_DEFAULT
    return value if value > 0 else CLOUDFRONT_MIN_HSTS_MAX_AGE_DEFAULT


class cloudfront_distributions_security_headers_enforced(Check):
    """Verify that CloudFront distributions enforce security response headers.

    A distribution PASSES when every cache behavior (default and additional)
    has a response headers policy that configures Strict-Transport-Security,
    X-Content-Type-Options and X-Frame-Options, and the Strict-Transport-Security
    max-age is at least ``cloudfront_min_hsts_max_age`` seconds (one year by
    default).
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check against CloudFront distributions.

        Returns:
            A list of reports with each distribution security headers status.
        """

        findings = []
        min_hsts_max_age = _resolve_min_hsts_max_age(
            cloudfront_client.audit_config.get("cloudfront_min_hsts_max_age")
        )
        for distribution in cloudfront_client.distributions.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=distribution)
            cache_behaviors = distribution.cache_behaviors or [
                CacheBehavior(path_pattern=DEFAULT_PATH_PATTERN)
            ]

            issues = []
            for cache_behavior in cache_behaviors:
                if cache_behavior.path_pattern == DEFAULT_PATH_PATTERN:
                    label = "default cache behavior"
                else:
                    label = f"cache behavior {cache_behavior.path_pattern}"

                policy_id = cache_behavior.response_headers_policy_id
                if not policy_id:
                    issues.append(f"{label} has no response headers policy")
                    continue

                policy = cloudfront_client.response_headers_policies.get(policy_id)
                if not policy:
                    issues.append(
                        f"{label} response headers policy {policy_id} could not be retrieved"
                    )
                    continue

                missing_headers = []
                if not policy.strict_transport_security:
                    missing_headers.append("Strict-Transport-Security")
                if not policy.content_type_options:
                    missing_headers.append("X-Content-Type-Options")
                if not policy.frame_options:
                    missing_headers.append("X-Frame-Options")
                if missing_headers:
                    issues.append(f"{label} is missing {', '.join(missing_headers)}")
                if (
                    policy.strict_transport_security
                    and policy.strict_transport_security_max_age < min_hsts_max_age
                ):
                    issues.append(
                        f"{label} has Strict-Transport-Security max-age "
                        f"{policy.strict_transport_security_max_age}, below the "
                        f"minimum {min_hsts_max_age}"
                    )

            if issues:
                report.status = "FAIL"
                report.status_extended = (
                    f"CloudFront Distribution {distribution.id} does not enforce "
                    f"security headers on all cache behaviors: {'; '.join(issues)}."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"CloudFront Distribution {distribution.id} enforces "
                    "Strict-Transport-Security, X-Content-Type-Options and "
                    "X-Frame-Options on all cache behaviors, with a "
                    f"Strict-Transport-Security max-age of at least {min_hsts_max_age} "
                    "seconds."
                )
            findings.append(report)

        return findings
