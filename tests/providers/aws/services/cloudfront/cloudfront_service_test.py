from unittest import mock
from unittest.mock import patch

import botocore
import pytest
from boto3 import client
from botocore.exceptions import ClientError
from moto import mock_aws

from prowler.providers.aws.services.cloudfront.cloudfront_service import (
    CacheBehavior,
    CloudFront,
    DefaultCacheConfigBehaviour,
    Distribution,
    GeoRestrictionType,
    Origin,
    SSLSupportMethod,
    ViewerProtocolPolicy,
)
from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider


def example_distribution_config(ref):
    """Return a basic example distribution config for use in tests."""
    return {
        "CallerReference": ref,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "origin1",
                    "DomainName": "asdf.s3.us-east-1.amazonaws.com",
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                },
            ],
        },
        "OriginGroups": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "origin-group1",
                    "FailoverCriteria": {
                        "StatusCodes": {"Quantity": 1, "Items": [500]}
                    },
                    "Members": {
                        "Quantity": 2,
                        "Items": [
                            {
                                "OriginId": "origin1",
                            },
                            {
                                "OriginId": "origin2",
                            },
                        ],
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "origin1",
            "ViewerProtocolPolicy": "allow-all",
            "MinTTL": 10,
            "ForwardedValues": {
                "QueryString": False,
                "Cookies": {"Forward": "none"},
            },
        },
        "ViewerCertificate": {
            "SSLSupportMethod": "static-ip",
            "Certificate": "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012",
            "MinimumProtocolVersion": "TLSv1.3_2025",
        },
        "Comment": "an optional comment that's not actually optional",
        "Enabled": False,
    }


# Mocking Access Analyzer Calls
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    """
    As you can see the operation_name has the list_analyzers snake_case form but
    we are using the ListAnalyzers form.
    Rationale -> https://github.com/boto/botocore/blob/develop/botocore/client.py#L810:L816

    We have to mock every AWS API call using Boto3
    """
    if operation_name == "GetDistributionConfig":
        if kwarg["Id"]:
            return {
                "DistributionConfig": {
                    "Origins": {"Quantity": 123, "Items": []},
                    "OriginGroups": {"Quantity": 123, "Items": []},
                    "DefaultCacheBehavior": {
                        "TargetOriginId": "",
                        "TrustedSigners": {
                            "Enabled": False,
                            "Quantity": 123,
                            "Items": [
                                "",
                            ],
                        },
                        "TrustedKeyGroups": {
                            "Enabled": False,
                            "Quantity": 123,
                            "Items": [
                                "",
                            ],
                        },
                        "ViewerProtocolPolicy": "https-only",
                        "AllowedMethods": {
                            "Quantity": 123,
                            "Items": [
                                "GET",
                            ],
                            "CachedMethods": {
                                "Quantity": 123,
                                "Items": [
                                    "GET",
                                ],
                            },
                        },
                        "SmoothStreaming": False,
                        "Compress": False,
                        "LambdaFunctionAssociations": {},
                        "FunctionAssociations": {},
                        "FieldLevelEncryptionId": "enabled",
                        "RealtimeLogConfigArn": "test-log-arn",
                        "CachePolicyId": "",
                        "OriginRequestPolicyId": "",
                        "ResponseHeadersPolicyId": "",
                        "ForwardedValues": {
                            "QueryString": False,
                            "Cookies": {},
                            "Headers": {},
                            "QueryStringCacheKeys": {},
                        },
                        "MinTTL": 123,
                        "DefaultTTL": 123,
                        "MaxTTL": 123,
                    },
                    "CacheBehaviors": {},
                    "CustomErrorResponses": {},
                    "Comment": "",
                    "Logging": {
                        "Enabled": True,
                        "IncludeCookies": False,
                        "Bucket": "",
                        "Prefix": "",
                    },
                    "PriceClass": "PriceClass_All",
                    "Enabled": False,
                    "ViewerCertificate": {},
                    "Restrictions": {
                        "GeoRestriction": {
                            "RestrictionType": "blacklist",
                            "Quantity": 123,
                            "Items": [
                                "",
                            ],
                        }
                    },
                    "WebACLId": "test-web-acl",
                    "HttpVersion": "http2and3",
                    "IsIPV6Enabled": False,
                },
                "ETag": "",
            }
    if operation_name == "ListTagsForResource":
        return {
            "Tags": {
                "Items": [
                    {"Key": "test", "Value": "test"},
                ]
            }
        }
    if operation_name == "DescribeDeliverySources":
        return {"deliverySources": []}
    if operation_name == "DescribeDeliveries":
        return {"deliveries": []}
    return make_api_call(self, operation_name, kwarg)


# Patch every AWS call using Boto3
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
class Test_CloudFront_Service:
    @mock_aws
    @pytest.mark.parametrize("failed_index", [0, 1, 2])
    @pytest.mark.parametrize("error_code", ["AccessDenied", "NoSuchDistribution"])
    def test_get_distribution_config_continues_after_error(
        self, failed_index, error_code
    ):
        cloudfront_client = client("cloudfront", region_name=AWS_REGION_US_EAST_1)
        distribution_ids = [
            cloudfront_client.create_distribution(
                DistributionConfig=example_distribution_config(f"config-{index}")
            )["Distribution"]["Id"]
            for index in range(3)
        ]
        failed_id = distribution_ids[failed_index]

        def config_error(api_client, operation_name, parameters):
            if (
                operation_name == "GetDistributionConfig"
                and parameters["Id"] == failed_id
            ):
                raise ClientError(
                    {
                        "Error": {
                            "Code": error_code,
                            "Message": "Unavailable distribution",
                        }
                    },
                    operation_name,
                )
            return mock_make_api_call(api_client, operation_name, parameters)

        with patch("botocore.client.BaseClient._make_api_call", new=config_error):
            cloudfront = CloudFront(set_mocked_aws_provider([AWS_REGION_US_EAST_1]))

        assert set(cloudfront.distributions) == set(distribution_ids)
        for distribution_id in distribution_ids:
            distribution = cloudfront.distributions[distribution_id]
            if distribution_id == failed_id:
                assert distribution.default_cache_config is None
            else:
                assert distribution.logging_enabled is True
                assert distribution.web_acl_id == "test-web-acl"
                assert (
                    distribution.default_cache_config.viewer_protocol_policy
                    == ViewerProtocolPolicy.https_only
                )

    @mock_aws
    @pytest.mark.parametrize("failed_index", [0, 1, 2])
    @pytest.mark.parametrize("error_code", ["AccessDenied", "NoSuchResource"])
    def test_list_tags_continues_after_error(self, failed_index, error_code):
        cloudfront_client = client("cloudfront", region_name=AWS_REGION_US_EAST_1)
        distribution_ids = [
            cloudfront_client.create_distribution(
                DistributionConfig=example_distribution_config(f"tags-{index}")
            )["Distribution"]["Id"]
            for index in range(3)
        ]
        failed_id = distribution_ids[failed_index]

        def tags_error(api_client, operation_name, parameters):
            if (
                api_client.meta.service_model.service_name == "cloudfront"
                and operation_name == "ListTagsForResource"
                and parameters["Resource"].endswith(f"/{failed_id}")
            ):
                raise ClientError(
                    {
                        "Error": {
                            "Code": error_code,
                            "Message": "Unavailable distribution",
                        }
                    },
                    operation_name,
                )
            return mock_make_api_call(api_client, operation_name, parameters)

        with patch("botocore.client.BaseClient._make_api_call", new=tags_error):
            cloudfront = CloudFront(set_mocked_aws_provider([AWS_REGION_US_EAST_1]))

        assert set(cloudfront.distributions) == set(distribution_ids)
        for distribution_id in distribution_ids:
            distribution = cloudfront.distributions[distribution_id]
            assert distribution.logging_enabled is True
            if distribution_id == failed_id:
                assert distribution.tags == []
            else:
                assert distribution.tags == [{"Key": "test", "Value": "test"}]

    # Test CloudFront Client
    @mock_aws
    def test_get_client(self):
        cloudfront = CloudFront(set_mocked_aws_provider())
        assert cloudfront.client.__class__.__name__ == "CloudFront"

    # Test CloudFront Session
    @mock_aws
    def test__get_session__(self):
        cloudfront = CloudFront(set_mocked_aws_provider())
        assert cloudfront.session.__class__.__name__ == "Session"

    # Test CloudFront Service
    @mock_aws
    def test__get_service__(self):
        cloudfront = CloudFront(set_mocked_aws_provider())
        assert cloudfront.service == "cloudfront"

    @mock_aws
    def test_list_distributionszero(self):
        cloudfront = CloudFront(set_mocked_aws_provider())

        assert len(cloudfront.distributions) == 0

    def test_list_distributionscomplete(self):
        from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER

        DISTRIBUTION_ID = "E27LVI50CSW06W"
        DISTRIBUTION_ARN = (
            f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
        )
        REGION = "us-east-1"
        LOGGING_ENABLED = True
        ORIGINS = [
            Origin(
                id="origin1",
                domain_name="asdf.s3.us-east-1.amazonaws.com",
                origin_protocol_policy="",
                origin_ssl_protocols=[],
            ),
        ]
        DEFAULT_CACHE_CONFIG = DefaultCacheConfigBehaviour(
            realtime_log_config_arn="test-log-arn",
            viewer_protocol_policy=ViewerProtocolPolicy.https_only,
            field_level_encryption_id="enabled",
        )
        GEO_RESTRICTION_TYPE = GeoRestrictionType.blacklist
        WEB_ACL_ID = "test-web-acl"
        TAGS = [
            {"Key": "test", "Value": "test"},
        ]
        SSL_SUPPORT_METHOD = SSLSupportMethod.sni_only
        CERTIFICATE = "arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012"
        MINIMUM_PROTOCOL_VERSION = "TLSv1.3_2025"

        cloudfront = mock.MagicMock
        cloudfront.distributions = {
            DISTRIBUTION_ID: Distribution(
                arn=DISTRIBUTION_ARN,
                id=DISTRIBUTION_ID,
                region=REGION,
                logging_enabled=LOGGING_ENABLED,
                origins=ORIGINS,
                default_cache_config=DEFAULT_CACHE_CONFIG,
                geo_restriction_type=GEO_RESTRICTION_TYPE,
                web_acl_id=WEB_ACL_ID,
                tags=TAGS,
                ssl_support_method=SSL_SUPPORT_METHOD,
                certificate=CERTIFICATE,
                minimum_protocol_version=MINIMUM_PROTOCOL_VERSION,
            )
        }

        assert len(cloudfront.distributions) == 1
        assert cloudfront.distributions[DISTRIBUTION_ID].arn == DISTRIBUTION_ARN
        assert cloudfront.distributions[DISTRIBUTION_ID].id == DISTRIBUTION_ID
        assert cloudfront.distributions[DISTRIBUTION_ID].region == AWS_REGION_US_EAST_1
        assert (
            cloudfront.distributions[DISTRIBUTION_ID].logging_enabled is LOGGING_ENABLED
        )
        for origin in cloudfront.distributions[DISTRIBUTION_ID].origins:
            assert origin.id == "origin1"
            assert origin.domain_name == "asdf.s3.us-east-1.amazonaws.com"
            assert origin.origin_protocol_policy == ""
            assert origin.origin_ssl_protocols == []
        assert (
            cloudfront.distributions[DISTRIBUTION_ID].geo_restriction_type
            == GEO_RESTRICTION_TYPE
        )
        assert cloudfront.distributions[DISTRIBUTION_ID].web_acl_id == "test-web-acl"
        assert (
            cloudfront.distributions[
                DISTRIBUTION_ID
            ].default_cache_config.realtime_log_config_arn
            == DEFAULT_CACHE_CONFIG.realtime_log_config_arn
        )
        assert (
            cloudfront.distributions[
                DISTRIBUTION_ID
            ].default_cache_config.viewer_protocol_policy
            == DEFAULT_CACHE_CONFIG.viewer_protocol_policy
        )
        assert (
            cloudfront.distributions[
                DISTRIBUTION_ID
            ].default_cache_config.field_level_encryption_id
            == DEFAULT_CACHE_CONFIG.field_level_encryption_id
        )
        assert cloudfront.distributions[DISTRIBUTION_ID].tags == TAGS
        assert (
            cloudfront.distributions[DISTRIBUTION_ID].minimum_protocol_version
            == MINIMUM_PROTOCOL_VERSION
        )

    @mock_aws
    def test_default_cache_config_without_field_level_encryption_id(self):
        cloudfront_client = client("cloudfront", region_name=AWS_REGION_US_EAST_1)
        distribution_id = cloudfront_client.create_distribution(
            DistributionConfig=example_distribution_config("no-fle-id")
        )["Distribution"]["Id"]

        def config_without_fle(api_client, operation_name, parameters):
            response = mock_make_api_call(api_client, operation_name, parameters)
            if operation_name == "GetDistributionConfig":
                default_behavior = response["DistributionConfig"][
                    "DefaultCacheBehavior"
                ]
                default_behavior.pop("FieldLevelEncryptionId", None)
                default_behavior["TargetOriginId"] = "origin1"
                default_behavior["ViewerProtocolPolicy"] = "allow-all"
            return response

        with patch("botocore.client.BaseClient._make_api_call", new=config_without_fle):
            cloudfront = CloudFront(set_mocked_aws_provider([AWS_REGION_US_EAST_1]))

        default_cache_config = cloudfront.distributions[
            distribution_id
        ].default_cache_config
        assert default_cache_config is not None
        assert default_cache_config.field_level_encryption_id == ""
        assert default_cache_config.target_origin_id == "origin1"
        assert (
            default_cache_config.viewer_protocol_policy
            == ViewerProtocolPolicy.allow_all
        )

    def test_get_log_delivery_sources_with_active_delivery(self):
        from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER

        DISTRIBUTION_ID = "E27LVI50CSW06W"
        DISTRIBUTION_ARN = (
            f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
        )
        REGION = "us-east-1"

        distributions = {
            DISTRIBUTION_ID: Distribution(
                arn=DISTRIBUTION_ARN,
                id=DISTRIBUTION_ID,
                region=REGION,
                origins=[],
                origin_failover=False,
            )
        }

        mock_logs_client = mock.MagicMock()
        mock_paginator_sources = mock.MagicMock()
        mock_paginator_sources.paginate.return_value = [
            {
                "deliverySources": [
                    {
                        "name": "cf-source-1",
                        "service": "cloudfront",
                        "resourceArns": [DISTRIBUTION_ARN],
                    },
                ]
            }
        ]
        mock_paginator_deliveries = mock.MagicMock()
        mock_paginator_deliveries.paginate.return_value = [
            {
                "deliveries": [
                    {
                        "id": "delivery-1",
                        "deliverySourceName": "cf-source-1",
                        "deliveryDestinationArn": "arn:aws:logs:us-east-1:123456789012:log-group:cf-logs",
                    },
                ]
            }
        ]

        def paginator_side_effect(operation):
            if operation == "describe_delivery_sources":
                return mock_paginator_sources
            if operation == "describe_deliveries":
                return mock_paginator_deliveries

        mock_logs_client.get_paginator.side_effect = paginator_side_effect

        service = mock.MagicMock()
        service.service = "cloudfront"
        service.session.client.return_value = mock_logs_client

        CloudFront._get_log_delivery_sources(service, distributions, REGION)

        assert distributions[DISTRIBUTION_ID].logging_v2_enabled is True

    def test_get_log_delivery_sources_source_without_delivery(self):
        from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER

        DISTRIBUTION_ID = "E27LVI50CSW06W"
        DISTRIBUTION_ARN = (
            f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
        )
        REGION = "us-east-1"

        distributions = {
            DISTRIBUTION_ID: Distribution(
                arn=DISTRIBUTION_ARN,
                id=DISTRIBUTION_ID,
                region=REGION,
                origins=[],
                origin_failover=False,
            )
        }

        mock_logs_client = mock.MagicMock()
        mock_paginator_sources = mock.MagicMock()
        mock_paginator_sources.paginate.return_value = [
            {
                "deliverySources": [
                    {
                        "name": "cf-source-1",
                        "service": "cloudfront",
                        "resourceArns": [DISTRIBUTION_ARN],
                    },
                ]
            }
        ]
        mock_paginator_deliveries = mock.MagicMock()
        mock_paginator_deliveries.paginate.return_value = [{"deliveries": []}]

        def paginator_side_effect(operation):
            if operation == "describe_delivery_sources":
                return mock_paginator_sources
            if operation == "describe_deliveries":
                return mock_paginator_deliveries

        mock_logs_client.get_paginator.side_effect = paginator_side_effect

        service = mock.MagicMock()
        service.service = "cloudfront"
        service.session.client.return_value = mock_logs_client

        CloudFront._get_log_delivery_sources(service, distributions, REGION)

        assert distributions[DISTRIBUTION_ID].logging_v2_enabled is False

    def test_get_log_delivery_sources_no_matching_sources(self):
        from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER

        DISTRIBUTION_ID = "E27LVI50CSW06W"
        DISTRIBUTION_ARN = (
            f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
        )
        REGION = "us-east-1"

        distributions = {
            DISTRIBUTION_ID: Distribution(
                arn=DISTRIBUTION_ARN,
                id=DISTRIBUTION_ID,
                region=REGION,
                origins=[],
                origin_failover=False,
            )
        }

        mock_logs_client = mock.MagicMock()
        mock_paginator_sources = mock.MagicMock()
        mock_paginator_sources.paginate.return_value = [
            {
                "deliverySources": [
                    {
                        "name": "other-source",
                        "service": "VPC",
                        "resourceArns": ["arn:aws:some:other:resource"],
                    },
                ]
            }
        ]

        mock_logs_client.get_paginator.return_value = mock_paginator_sources

        service = mock.MagicMock()
        service.service = "cloudfront"
        service.session.client.return_value = mock_logs_client

        CloudFront._get_log_delivery_sources(service, distributions, REGION)

        assert distributions[DISTRIBUTION_ID].logging_v2_enabled is False

    def test_list_distributions_cache_behaviors(self):
        from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER

        DISTRIBUTION_ID = "E27LVI50CSW06W"
        DISTRIBUTION_ARN = (
            f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
        )
        mock_client = mock.MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [
            {
                "DistributionList": {
                    "Items": [
                        {
                            "Id": DISTRIBUTION_ID,
                            "ARN": DISTRIBUTION_ARN,
                            "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
                            "DefaultCacheBehavior": {
                                "ResponseHeadersPolicyId": "secure-policy",
                                "TargetOriginId": "origin-default",
                            },
                            "CacheBehaviors": {
                                "Quantity": 2,
                                "Items": [
                                    {
                                        "PathPattern": "/api/*",
                                        "ResponseHeadersPolicyId": "secure-policy",
                                        "ViewerProtocolPolicy": "allow-all",
                                        "TargetOriginId": "origin-api",
                                    },
                                    {
                                        "PathPattern": "/static/*",
                                        "TargetOriginId": "origin-static",
                                    },
                                ],
                            },
                        }
                    ]
                }
            }
        ]
        service = mock.MagicMock()
        service.audit_resources = []
        service.distributions = {}

        CloudFront._list_distributions(service, mock_client, AWS_REGION_US_EAST_1)

        assert service.distributions[DISTRIBUTION_ID].cache_behaviors == [
            CacheBehavior(
                path_pattern="Default (*)",
                response_headers_policy_id="secure-policy",
                target_origin_id="origin-default",
            ),
            CacheBehavior(
                path_pattern="/api/*",
                response_headers_policy_id="secure-policy",
                viewer_protocol_policy=ViewerProtocolPolicy.allow_all,
                target_origin_id="origin-api",
            ),
            CacheBehavior(
                path_pattern="/static/*",
                response_headers_policy_id="",
                target_origin_id="origin-static",
            ),
        ]

    @pytest.mark.parametrize(
        "origin_groups, expected",
        [
            ({}, False),
            ({"OriginGroups": {"Quantity": 0}}, False),
            (
                {
                    "OriginGroups": {
                        "Quantity": 1,
                        "Items": [{"Id": "group", "Members": {"Quantity": 2}}],
                    }
                },
                True,
            ),
        ],
    )
    def test_list_distributions_origin_failover(self, origin_groups, expected):
        mock_client = mock.MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [
            {
                "DistributionList": {
                    "Items": [
                        {
                            "Id": "E27LVI50CSW06W",
                            "ARN": "arn:aws:cloudfront::123456789012:distribution/E27LVI50CSW06W",
                            "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
                            **origin_groups,
                        }
                    ]
                }
            }
        ]
        service = mock.MagicMock()
        service.audit_resources = []
        service.distributions = {}

        CloudFront._list_distributions(service, mock_client, AWS_REGION_US_EAST_1)

        assert service.distributions["E27LVI50CSW06W"].origin_failover is expected

    def test_list_distributions_origin_group_members(self):
        mock_client = mock.MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [
            {
                "DistributionList": {
                    "Items": [
                        {
                            "Id": "E27LVI50CSW06W",
                            "ARN": "arn:aws:cloudfront::123456789012:distribution/E27LVI50CSW06W",
                            "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
                            "OriginGroups": {
                                "Quantity": 1,
                                "Items": [
                                    {
                                        "Id": "group",
                                        "Members": {
                                            "Quantity": 2,
                                            "Items": [
                                                {"OriginId": "web"},
                                                {"OriginId": "api"},
                                            ],
                                        },
                                    }
                                ],
                            },
                        }
                    ]
                }
            }
        ]
        service = mock.MagicMock()
        service.audit_resources = []
        service.distributions = {}

        CloudFront._list_distributions(service, mock_client, AWS_REGION_US_EAST_1)

        assert service.distributions["E27LVI50CSW06W"].origin_group_members == {
            "group": ["web", "api"]
        }

    def test_get_response_headers_policies(self):
        from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER

        DISTRIBUTION_ID = "E27LVI50CSW06W"
        DISTRIBUTION_ARN = (
            f"arn:aws:cloudfront::{AWS_ACCOUNT_NUMBER}:distribution/{DISTRIBUTION_ID}"
        )
        distributions = {
            DISTRIBUTION_ID: Distribution(
                arn=DISTRIBUTION_ARN,
                id=DISTRIBUTION_ID,
                region=AWS_REGION_US_EAST_1,
                origins=[],
                cache_behaviors=[
                    CacheBehavior(
                        path_pattern="Default (*)",
                        response_headers_policy_id="secure-policy",
                    ),
                    CacheBehavior(
                        path_pattern="/api/*",
                        response_headers_policy_id="partial-policy",
                    ),
                    CacheBehavior(
                        path_pattern="/old/*",
                        response_headers_policy_id="broken-policy",
                    ),
                    CacheBehavior(path_pattern="/static/*"),
                ],
            )
        }

        def get_response_headers_policy(Id):
            if Id == "broken-policy":
                raise Exception("AccessDenied")
            security_headers = {"ContentTypeOptions": {"Override": True}}
            if Id == "secure-policy":
                security_headers.update(
                    {
                        "StrictTransportSecurity": {
                            "Override": True,
                            "AccessControlMaxAgeSec": 31536000,
                        },
                        "FrameOptions": {"Override": True, "FrameOption": "DENY"},
                    }
                )
            return {
                "ResponseHeadersPolicy": {
                    "Id": Id,
                    "ResponseHeadersPolicyConfig": {
                        "Name": Id,
                        "SecurityHeadersConfig": security_headers,
                    },
                }
            }

        mock_client = mock.MagicMock()
        mock_client.get_response_headers_policy.side_effect = (
            get_response_headers_policy
        )
        service = mock.MagicMock()
        service.response_headers_policies = {}

        CloudFront._get_response_headers_policies(
            service, mock_client, distributions, AWS_REGION_US_EAST_1
        )

        assert mock_client.get_response_headers_policy.call_count == 3
        assert set(service.response_headers_policies) == {
            "secure-policy",
            "partial-policy",
        }
        secure = service.response_headers_policies["secure-policy"]
        assert secure.strict_transport_security is True
        assert secure.content_type_options is True
        assert secure.frame_options is True
        partial = service.response_headers_policies["partial-policy"]
        assert partial.name == "partial-policy"
        assert partial.strict_transport_security is False
        assert partial.content_type_options is True
        assert partial.frame_options is False
