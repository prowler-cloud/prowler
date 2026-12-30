from enum import Enum
from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService

DEFAULT_PATH_PATTERN = "Default (*)"


class CloudFront(AWSService):
    def __init__(self, provider):
        # Call AWSService's __init__
        super().__init__(__class__.__name__, provider, global_service=True)
        self.distributions = {}
        self.response_headers_policies = {}
        self._list_distributions(self.client, self.region)
        self._get_distribution_config(self.client, self.distributions, self.region)
        self._list_tags_for_resource(self.client, self.distributions, self.region)
        self._get_log_delivery_sources(self.distributions, self.region)
        self._get_response_headers_policies(
            self.client, self.distributions, self.region
        )

    def _list_distributions(self, client, region) -> dict:
        logger.info("CloudFront - Listing Distributions...")
        try:
            list_ditributions_paginator = client.get_paginator("list_distributions")
            for page in list_ditributions_paginator.paginate():
                if "Items" in page["DistributionList"]:
                    for item in page["DistributionList"]["Items"]:
                        if not self.audit_resources or (
                            is_resource_filtered(item["ARN"], self.audit_resources)
                        ):
                            distribution_id = item["Id"]
                            distribution_arn = item["ARN"]
                            origin_groups = item.get("OriginGroups", {}).get(
                                "Items", []
                            )
                            origin_failover = bool(origin_groups) and all(
                                origin_group.get("Members", {}).get("Quantity", 0) >= 2
                                for origin_group in origin_groups
                            )
                            origin_group_members = {
                                origin_group["Id"]: [
                                    member["OriginId"]
                                    for member in origin_group.get("Members", {}).get(
                                        "Items", []
                                    )
                                ]
                                for origin_group in origin_groups
                            }
                            default_certificate = item["ViewerCertificate"][
                                "CloudFrontDefaultCertificate"
                            ]
                            certificate = item["ViewerCertificate"].get(
                                "Certificate", ""
                            )
                            ssl_support_method = SSLSupportMethod(
                                item["ViewerCertificate"].get(
                                    "SSLSupportMethod", "static-ip"
                                )
                            )
                            minimum_protocol_version = item["ViewerCertificate"].get(
                                "MinimumProtocolVersion", ""
                            )
                            origins = []
                            for origin in item.get("Origins", {}).get("Items", []):
                                origins.append(
                                    Origin(
                                        id=origin["Id"],
                                        domain_name=origin["DomainName"],
                                        origin_protocol_policy=origin.get(
                                            "CustomOriginConfig", {}
                                        ).get("OriginProtocolPolicy", ""),
                                        origin_ssl_protocols=origin.get(
                                            "CustomOriginConfig", {}
                                        )
                                        .get("OriginSslProtocols", {})
                                        .get("Items", []),
                                        origin_access_control=origin.get(
                                            "OriginAccessControlId", ""
                                        ),
                                        s3_origin_config=origin.get(
                                            "S3OriginConfig", {}
                                        ),
                                    )
                                )
                            cache_behaviors = [
                                CacheBehavior(
                                    path_pattern=DEFAULT_PATH_PATTERN,
                                    response_headers_policy_id=item.get(
                                        "DefaultCacheBehavior", {}
                                    ).get("ResponseHeadersPolicyId", ""),
                                    viewer_protocol_policy=item.get(
                                        "DefaultCacheBehavior", {}
                                    ).get("ViewerProtocolPolicy"),
                                    target_origin_id=item.get(
                                        "DefaultCacheBehavior", {}
                                    ).get("TargetOriginId", ""),
                                )
                            ]
                            for cache_behavior in item.get("CacheBehaviors", {}).get(
                                "Items", []
                            ):
                                cache_behaviors.append(
                                    CacheBehavior(
                                        path_pattern=cache_behavior.get(
                                            "PathPattern", ""
                                        ),
                                        response_headers_policy_id=cache_behavior.get(
                                            "ResponseHeadersPolicyId", ""
                                        ),
                                        viewer_protocol_policy=cache_behavior.get(
                                            "ViewerProtocolPolicy"
                                        ),
                                        target_origin_id=cache_behavior.get(
                                            "TargetOriginId", ""
                                        ),
                                    )
                                )
                            distribution = Distribution(
                                arn=distribution_arn,
                                id=distribution_id,
                                origins=origins,
                                region=region,
                                origin_failover=origin_failover,
                                ssl_support_method=ssl_support_method,
                                default_certificate=default_certificate,
                                certificate=certificate,
                                minimum_protocol_version=minimum_protocol_version,
                                cache_behaviors=cache_behaviors,
                                origin_group_members=origin_group_members,
                            )
                            self.distributions[distribution_id] = distribution

        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_distribution_config(self, client, distributions, region) -> dict:
        """Collect configuration independently for each distribution."""
        logger.info("CloudFront - Getting Distributions...")
        for distribution_id in distributions.keys():
            try:
                distribution_config = client.get_distribution_config(Id=distribution_id)

                # Global Config
                distributions[distribution_id].logging_enabled = distribution_config[
                    "DistributionConfig"
                ]["Logging"]["Enabled"]
                distributions[distribution_id].geo_restriction_type = (
                    GeoRestrictionType(
                        distribution_config["DistributionConfig"]["Restrictions"][
                            "GeoRestriction"
                        ]["RestrictionType"]
                    )
                )
                distributions[distribution_id].web_acl_id = distribution_config[
                    "DistributionConfig"
                ]["WebACLId"]
                distributions[distribution_id].default_root_object = (
                    distribution_config["DistributionConfig"].get(
                        "DefaultRootObject", ""
                    )
                )
                distributions[distribution_id].viewer_protocol_policy = (
                    distribution_config["DistributionConfig"][
                        "DefaultCacheBehavior"
                    ].get("ViewerProtocolPolicy", "")
                )

                # Default Cache Config
                default_cache_config = DefaultCacheConfigBehaviour(
                    realtime_log_config_arn=distribution_config["DistributionConfig"][
                        "DefaultCacheBehavior"
                    ].get("RealtimeLogConfigArn"),
                    viewer_protocol_policy=ViewerProtocolPolicy(
                        distribution_config["DistributionConfig"][
                            "DefaultCacheBehavior"
                        ].get("ViewerProtocolPolicy")
                    ),
                    field_level_encryption_id=distribution_config["DistributionConfig"][
                        "DefaultCacheBehavior"
                    ].get("FieldLevelEncryptionId", ""),
                )
                distributions[distribution_id].default_cache_config = (
                    default_cache_config
                )
                default_cache_config.target_origin_id = distribution_config[
                    "DistributionConfig"
                ]["DefaultCacheBehavior"].get("TargetOriginId", "")

            except Exception as error:
                logger.error(
                    f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

    def _list_tags_for_resource(self, client, distributions, region):
        """Collect tags independently for each distribution."""
        logger.info("CloudFront - List Tags...")
        for distribution in distributions.values():
            try:
                response = client.list_tags_for_resource(Resource=distribution.arn)[
                    "Tags"
                ]
                distribution.tags = response.get("Items")
            except Exception as error:
                logger.error(
                    f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

    def _get_log_delivery_sources(self, distributions, region):
        """Check for Standard Logging v2 via CloudWatch Logs delivery sources.

        A delivery source alone is not enough. We must also verify that an
        active delivery exists for the source, otherwise logs are not flowing.
        """
        logger.info("CloudFront - Checking CloudWatch Logs delivery sources...")
        try:
            distribution_arns = {
                dist.arn: dist_id for dist_id, dist in distributions.items()
            }
            if not distribution_arns:
                return

            # CloudFront delivery sources live in the global region (us-east-1),
            # not the profile's default region.
            global_region = self.provider.get_global_region()
            logs_client = self.session.client("logs", region_name=global_region)

            # Find delivery sources whose resourceArns match a distribution
            matching_sources = {}
            paginator = logs_client.get_paginator("describe_delivery_sources")
            for page in paginator.paginate():
                for source in page.get("deliverySources", []):
                    if source.get("service") != self.service:
                        continue
                    for resource_arn in source.get("resourceArns", []):
                        if resource_arn in distribution_arns:
                            source_name = source.get("name", "")
                            matching_sources[source_name] = resource_arn

            if not matching_sources:
                return

            # Verify at least one active delivery exists per source
            paginator = logs_client.get_paginator("describe_deliveries")
            for page in paginator.paginate():
                for delivery in page.get("deliveries", []):
                    source_name = delivery.get("deliverySourceName", "")
                    if source_name in matching_sources:
                        resource_arn = matching_sources[source_name]
                        dist_id = distribution_arns[resource_arn]
                        distributions[dist_id].logging_v2_enabled = True
        except Exception as error:
            logger.error(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_response_headers_policies(self, client, distributions, region):
        """Retrieve the response headers policies attached to cache behaviors.

        Each unique policy (custom or AWS-managed) is fetched once. A failure
        to read one policy does not prevent the others from being collected.
        """
        logger.info("CloudFront - Getting Response Headers Policies...")
        policy_ids = {
            cache_behavior.response_headers_policy_id
            for distribution in distributions.values()
            for cache_behavior in distribution.cache_behaviors
            if cache_behavior.response_headers_policy_id
        }
        for policy_id in policy_ids:
            try:
                policy = client.get_response_headers_policy(Id=policy_id)[
                    "ResponseHeadersPolicy"
                ]
                config = policy.get("ResponseHeadersPolicyConfig", {})
                security_headers = config.get("SecurityHeadersConfig", {})
                self.response_headers_policies[policy_id] = ResponseHeadersPolicy(
                    id=policy_id,
                    name=config.get("Name", ""),
                    strict_transport_security="StrictTransportSecurity"
                    in security_headers,
                    content_type_options="ContentTypeOptions" in security_headers,
                    frame_options="FrameOptions" in security_headers,
                )
            except Exception as error:
                logger.error(
                    f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class OriginsSSLProtocols(Enum):
    SSLv3 = "SSLv3"
    TLSv1 = "TLSv1"
    TLSv1_1 = "TLSv1.1"
    TLSv1_2 = "TLSv1.2"


class ViewerProtocolPolicy(Enum):
    """The protocol that viewers can use to access the files in the origin specified by TargetOriginId when a request matches the path pattern in PathPattern"""

    allow_all = "allow-all"
    redirect_to_https = "redirect-to-https"
    https_only = "https-only"


class GeoRestrictionType(Enum):
    """Method types that you want to use to restrict distribution of your content by country"""

    none = "none"
    blacklist = "blacklist"
    whitelist = "whitelist"


class SSLSupportMethod(Enum):
    """Method types that viewer want to accept HTTPS requests from"""

    static_ip = "static-ip"
    sni_only = "sni-only"
    vip = "vip"


class DefaultCacheConfigBehaviour(BaseModel):
    realtime_log_config_arn: Optional[str] = None
    viewer_protocol_policy: ViewerProtocolPolicy
    field_level_encryption_id: str
    target_origin_id: str = ""


class CacheBehavior(BaseModel):
    """Cache behavior of a CloudFront distribution.

    Attributes:
        path_pattern: Path pattern of the behavior, or "Default (*)" for the
            default cache behavior.
        response_headers_policy_id: ID of the attached response headers
            policy, empty if none is attached.
        viewer_protocol_policy: Protocols that viewers can use to access the
            files that match the path pattern.
        target_origin_id: ID of the origin or origin group that receives the
            requests matching the path pattern.
    """

    path_pattern: str
    response_headers_policy_id: str = ""
    viewer_protocol_policy: Optional[ViewerProtocolPolicy] = None
    target_origin_id: str = ""


class ResponseHeadersPolicy(BaseModel):
    """Security headers configured in a CloudFront response headers policy.

    Attributes:
        id: Response headers policy ID.
        name: Response headers policy name.
        strict_transport_security: Whether the Strict-Transport-Security
            header is configured.
        content_type_options: Whether the X-Content-Type-Options header is
            configured.
        frame_options: Whether the X-Frame-Options header is configured.
    """

    id: str
    name: str = ""
    strict_transport_security: bool = False
    content_type_options: bool = False
    frame_options: bool = False


class Origin(BaseModel):
    id: str
    domain_name: str
    origin_protocol_policy: str
    origin_ssl_protocols: list[str]
    origin_access_control: Optional[str] = None
    s3_origin_config: Optional[dict] = None


class Distribution(BaseModel):
    """Distribution holds a CloudFront Distribution resource"""

    arn: str
    id: str
    region: str
    logging_enabled: bool = False
    logging_v2_enabled: bool = False
    default_cache_config: Optional[DefaultCacheConfigBehaviour] = None
    geo_restriction_type: Optional[GeoRestrictionType] = None
    origins: list[Origin]
    web_acl_id: str = ""
    default_certificate: Optional[bool] = None
    default_root_object: Optional[str] = None
    viewer_protocol_policy: Optional[str] = None
    tags: Optional[list] = []
    origin_failover: Optional[bool] = None
    ssl_support_method: Optional[SSLSupportMethod] = None
    certificate: Optional[str] = None
    minimum_protocol_version: str = ""
    cache_behaviors: list[CacheBehavior] = []
    origin_group_members: dict[str, list[str]] = {}
