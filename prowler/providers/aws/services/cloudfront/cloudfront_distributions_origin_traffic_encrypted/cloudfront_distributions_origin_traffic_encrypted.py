from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.cloudfront.cloudfront_client import (
    cloudfront_client,
)
from prowler.providers.aws.services.cloudfront.cloudfront_service import (
    DEFAULT_PATH_PATTERN,
    ViewerProtocolPolicy,
)


def _origins_routed_to(target_origin_id, origin_group_members):
    """Return the origin IDs a cache behavior sends traffic to, expanding origin groups."""
    return origin_group_members.get(target_origin_id, [target_origin_id])


class cloudfront_distributions_origin_traffic_encrypted(Check):
    def execute(self):
        findings = []
        for distribution in cloudfront_client.distributions.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=distribution)
            report.status = "PASS"
            report.status_extended = f"CloudFront Distribution {distribution.id} does encrypt traffic to custom origins."
            unencrypted_origins = []

            # Viewer protocol policies of the cache behaviors, with the origin (or
            # origin group) each one routes to. The default behavior is included
            # even when its target is unknown, in which case it applies to every origin.
            routed_policies = []
            if distribution.default_cache_config:
                routed_policies.append(
                    (
                        distribution.default_cache_config.target_origin_id,
                        distribution.default_cache_config.viewer_protocol_policy,
                    )
                )
            for cache_behavior in distribution.cache_behaviors:
                if cache_behavior.path_pattern != DEFAULT_PATH_PATTERN:
                    routed_policies.append(
                        (
                            cache_behavior.target_origin_id,
                            cache_behavior.viewer_protocol_policy,
                        )
                    )

            for origin in distribution.origins:
                viewer_policies = [
                    policy
                    for target_origin_id, policy in routed_policies
                    if not target_origin_id
                    or origin.id
                    in _origins_routed_to(
                        target_origin_id, distribution.origin_group_members
                    )
                ]
                allows_http = ViewerProtocolPolicy.allow_all in viewer_policies

                if origin.s3_origin_config:
                    # For S3, only check the viewer protocol policy
                    if allows_http:
                        unencrypted_origins.append(origin.id)
                else:
                    # Regular check for custom origins (ALB, EC2, API Gateway, etc.)
                    if (
                        origin.origin_protocol_policy == ""
                        or origin.origin_protocol_policy == "http-only"
                    ) or (
                        origin.origin_protocol_policy == "match-viewer" and allows_http
                    ):
                        unencrypted_origins.append(origin.id)

            if unencrypted_origins:
                report.status = "FAIL"
                report.status_extended = f"CloudFront Distribution {distribution.id} does not encrypt traffic to custom origins {', '.join(unencrypted_origins)}."

            findings.append(report)

        return findings
