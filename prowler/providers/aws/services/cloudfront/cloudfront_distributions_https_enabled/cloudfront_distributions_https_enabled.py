from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.cloudfront.cloudfront_client import (
    cloudfront_client,
)
from prowler.providers.aws.services.cloudfront.cloudfront_service import (
    DEFAULT_PATH_PATTERN,
    ViewerProtocolPolicy,
)


class cloudfront_distributions_https_enabled(Check):
    def execute(self):
        findings = []
        for distribution in cloudfront_client.distributions.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=distribution)
            http_path_patterns = [
                cache_behavior.path_pattern
                for cache_behavior in distribution.cache_behaviors
                if cache_behavior.path_pattern != DEFAULT_PATH_PATTERN
                and cache_behavior.viewer_protocol_policy
                == ViewerProtocolPolicy.allow_all
            ]

            if (
                distribution.default_cache_config
                and distribution.default_cache_config.viewer_protocol_policy
                == ViewerProtocolPolicy.redirect_to_https
            ):
                report.status = "PASS"
                report.status_extended = (
                    f"CloudFront Distribution {distribution.id} has redirect to HTTPS."
                )
            elif (
                distribution.default_cache_config
                and distribution.default_cache_config.viewer_protocol_policy
                == ViewerProtocolPolicy.https_only
            ):
                report.status = "PASS"
                report.status_extended = (
                    f"CloudFront Distribution {distribution.id} has HTTPS only."
                )
            else:
                report.status = "FAIL"
                report.status_extended = f"CloudFront Distribution {distribution.id} viewers can use HTTP or HTTPS."

            # The default cache behavior does not apply to the paths that match
            # any other cache behavior
            if http_path_patterns:
                also = "" if report.status == "PASS" else ", also"
                report.status = "FAIL"
                report.status_extended = f"CloudFront Distribution {distribution.id} viewers can use HTTP or HTTPS{also} in the cache behaviors: {', '.join(http_path_patterns)}."

            findings.append(report)

        return findings
