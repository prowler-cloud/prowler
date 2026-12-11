from unittest.mock import patch

import botocore
import pytest
from boto3 import client, resource
from botocore.stub import Stubber
from moto import mock_aws

from prowler.providers.aws.services.wafv2.wafv2_service import Scope, WAFv2, WebAclv2
from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

# Original botocore _make_api_call function
orig = botocore.client.BaseClient._make_api_call

PAGED_ACL_FIRST_NAME = "paged-web-acl-1"
PAGED_ACL_SECOND_NAME = "paged-web-acl-2"
PAGED_ACL_FIRST_ARN = (
    "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/paged-web-acl-1"
)
PAGED_ACL_SECOND_ARN = (
    "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/paged-web-acl-2"
)
ASSOCIATED_ALB_ARN = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/test-alb/1234567890123456"
ASSOCIATED_USER_POOL_ARN = (
    "arn:aws:cognito-idp:eu-west-1:123456789012:userpool/eu-west-1_testpool"
)


def mock_make_api_call_list_web_acls_paginated(self, operation_name, kwarg):
    """Serve ListWebACLs across two pages, keyed off NextMarker so no state is shared.

    Page one carries a marker; page two carries none. Both pages return a Web ACL, so a
    collector that reads only the first response sees half the inventory.
    """
    if operation_name == "ListWebACLs":
        if not kwarg.get("NextMarker"):
            return {
                "WebACLs": [
                    {
                        "Name": PAGED_ACL_FIRST_NAME,
                        "Id": "paged-1",
                        "ARN": PAGED_ACL_FIRST_ARN,
                    }
                ],
                "NextMarker": "page-two",
            }
        return {
            "WebACLs": [
                {
                    "Name": PAGED_ACL_SECOND_NAME,
                    "Id": "paged-2",
                    "ARN": PAGED_ACL_SECOND_ARN,
                }
            ]
        }
    return orig(self, operation_name, kwarg)


def mock_make_api_call_list_web_acls_empty_page_with_marker(
    self, operation_name, kwarg
):
    """Serve an empty middle page that still carries a NextMarker.

    WAFv2 returns a marker even when a page held everything, so an empty page is the only
    reliable stop. Page one holds a Web ACL and a marker, page two is empty and still carries
    a marker, page three holds a second Web ACL. A collector that stops on the empty page
    reports one Web ACL; one that trusts the marker alone walks on and reports two.
    """
    if operation_name == "ListWebACLs":
        marker = kwarg.get("NextMarker")
        if not marker:
            return {
                "WebACLs": [
                    {
                        "Name": PAGED_ACL_FIRST_NAME,
                        "Id": "paged-1",
                        "ARN": PAGED_ACL_FIRST_ARN,
                    }
                ],
                "NextMarker": "page-two",
            }
        if marker == "page-two":
            return {"WebACLs": [], "NextMarker": "page-three"}
        return {
            "WebACLs": [
                {
                    "Name": PAGED_ACL_SECOND_NAME,
                    "Id": "paged-2",
                    "ARN": PAGED_ACL_SECOND_ARN,
                }
            ]
        }
    return orig(self, operation_name, kwarg)


def mock_make_api_call_list_web_acls_infinite_loop(self, operation_name, kwarg):
    """Return the same NextMarker forever to test the loop guard.

    Every ListWebACLs call returns one Web ACL and the marker "loop-forever". A paginator
    without a seen-set guard would spin indefinitely; one with the guard detects the
    repeated marker, logs an error, and terminates.
    """
    if operation_name == "ListWebACLs":
        return {
            "WebACLs": [
                {
                    "Name": PAGED_ACL_FIRST_NAME,
                    "Id": "paged-1",
                    "ARN": PAGED_ACL_FIRST_ARN,
                }
            ],
            "NextMarker": "loop-forever",
        }
    return orig(self, operation_name, kwarg)


class Test_WAFv2_Service:
    # Test WAFv2 Service
    @mock_aws
    def test_service(self):
        # WAFv2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws_provider)
        assert wafv2.service == "wafv2"

    # Test WAFv2 Client
    @mock_aws
    def test_client(self):
        # WAFv2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws_provider)
        for regional_client in wafv2.regional_clients.values():
            assert regional_client.__class__.__name__ == "WAFV2"

    # Test WAFv2 Session
    @mock_aws
    def test__get_session__(self):
        # WAFv2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws_provider)
        assert wafv2.session.__class__.__name__ == "Session"

    # Test WAFv2 Describe Regional Web ACLs
    @mock_aws
    def test_list_web_acls_regional(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_EU_WEST_1)
        waf = wafv2.create_web_acl(
            Scope="REGIONAL",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "idk",
            },
        )["Summary"]
        waf_arn = waf["ARN"]
        # WAFv2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws_provider)
        assert len(wafv2.web_acls) == 1
        assert wafv2.web_acls[waf_arn].name == waf["Name"]
        assert wafv2.web_acls[waf_arn].region == AWS_REGION_EU_WEST_1
        assert wafv2.web_acls[waf_arn].arn == waf["ARN"]
        assert wafv2.web_acls[waf_arn].id == waf["Id"]

    # Test WAFv2 Describe Global Web ACLs
    @mock_aws
    def test_list_web_acls_global(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_US_EAST_1)
        waf = wafv2.create_web_acl(
            Scope="CLOUDFRONT",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "idk",
            },
        )["Summary"]
        waf_arn = waf["ARN"]
        # WAFv2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        wafv2 = WAFv2(aws_provider)
        assert len(wafv2.web_acls) == 1
        assert wafv2.web_acls[waf_arn].name == waf["Name"]
        assert wafv2.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert wafv2.web_acls[waf_arn].arn == waf["ARN"]
        assert wafv2.web_acls[waf_arn].id == waf["Id"]

    # A single ListWebACLs call returns at most 100 Web ACLs. The documented contract
    # states NextMarker signals more objects remain, so the paginator must follow it.
    @patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_list_web_acls_paginated,
    )
    @mock_aws
    def test_list_web_acls_follows_next_marker(self):
        """Pagination across two pages collects both Web ACLs."""
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        wafv2 = WAFv2(aws_provider)

        assert len(wafv2.web_acls) == 2
        assert PAGED_ACL_FIRST_ARN in wafv2.web_acls
        assert PAGED_ACL_SECOND_ARN in wafv2.web_acls
        assert wafv2.web_acls[PAGED_ACL_FIRST_ARN].name == PAGED_ACL_FIRST_NAME
        assert wafv2.web_acls[PAGED_ACL_SECOND_ARN].name == PAGED_ACL_SECOND_NAME

    # An empty middle page must not terminate collection when NextMarker points to more data.
    # The documented contract states the marker signals more objects remain, so an empty page
    # with a marker indicates the API will return data on the next call.
    @patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_list_web_acls_empty_page_with_marker,
    )
    @mock_aws
    def test_list_web_acls_continues_past_an_empty_page_when_a_marker_remains(self):
        """Pagination continues through an empty middle page to collect all Web ACLs."""
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        wafv2 = WAFv2(aws_provider)

        assert len(wafv2.web_acls) == 2
        assert PAGED_ACL_FIRST_ARN in wafv2.web_acls
        assert PAGED_ACL_SECOND_ARN in wafv2.web_acls

    # The seen-set guard must terminate on a repeating marker without hanging. A marker that
    # never clears would spin indefinitely without this protection.
    @patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_list_web_acls_infinite_loop,
    )
    @mock_aws
    def test_list_web_acls_terminates_on_repeating_marker(self):
        """Pagination detects and breaks on a marker that repeats forever."""
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        # Patch logger to verify error is logged
        with patch(
            "prowler.providers.aws.services.wafv2.wafv2_service.logger"
        ) as mock_logger:
            wafv2 = WAFv2(aws_provider)

            # Service must terminate (not hang)
            assert len(wafv2.web_acls) == 1
            assert PAGED_ACL_FIRST_ARN in wafv2.web_acls

            # Loop detection must log an error for both CLOUDFRONT and REGIONAL scopes
            assert mock_logger.error.call_count >= 2
            error_messages = [call[0][0] for call in mock_logger.error.call_args_list]
            pagination_errors = [
                msg for msg in error_messages if "pagination loop detected" in msg
            ]
            assert len(pagination_errors) >= 2
            assert any(
                "loop-forever" in msg and "CLOUDFRONT" in msg
                for msg in pagination_errors
            )
            assert any(
                "loop-forever" in msg and "REGIONAL" in msg for msg in pagination_errors
            )

    # Test WAFv2 Describe Web ACLs Resources
    @mock_aws
    def test_list_resources_for_web_acl(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_EU_WEST_1)
        conn = client("elbv2", region_name=AWS_REGION_EU_WEST_1)
        ec2 = resource("ec2", region_name=AWS_REGION_EU_WEST_1)
        waf = wafv2.create_web_acl(
            Scope="REGIONAL",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "idk",
            },
        )["Summary"]
        waf_arn = waf["ARN"]
        security_group = ec2.create_security_group(
            GroupName="a-security-group", Description="First One"
        )
        vpc = ec2.create_vpc(CidrBlock="172.28.7.0/24", InstanceTenancy="default")
        subnet1 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.192/26",
            AvailabilityZone=f"{AWS_REGION_EU_WEST_1}a",
        )
        subnet2 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.0/26",
            AvailabilityZone=f"{AWS_REGION_EU_WEST_1}b",
        )

        lb = conn.create_load_balancer(
            Name="my-lb",
            Subnets=[subnet1.id, subnet2.id],
            SecurityGroups=[security_group.id],
            Scheme="internal",
            Type="application",
        )["LoadBalancers"][0]

        wafv2.associate_web_acl(WebACLArn=waf["ARN"], ResourceArn=lb["LoadBalancerArn"])
        # WAFv2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws_provider)
        wafv2.web_acls[waf_arn].albs.append(lb["LoadBalancerArn"])
        assert len(wafv2.web_acls) == 1
        assert len(wafv2.web_acls[waf_arn].albs) == 1
        assert lb["LoadBalancerArn"] in wafv2.web_acls[waf_arn].albs

    # Test WAFv2 describe Web user pools
    @mock_aws
    def test_list_resources_for_web_user_pools(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_EU_WEST_1)
        cognito = client("cognito-idp", region_name=AWS_REGION_EU_WEST_1)
        waf = wafv2.create_web_acl(
            Scope="REGIONAL",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "idk",
            },
        )["Summary"]
        waf_arn = waf["ARN"]
        user_pool = cognito.create_user_pool(PoolName="my-user-pool")["UserPool"]
        wafv2.associate_web_acl(WebACLArn=waf["ARN"], ResourceArn=user_pool["Arn"])
        # WAFv2 client for this test class
        aws = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws)
        wafv2.web_acls[waf_arn].user_pools.append(user_pool["Arn"])
        assert len(wafv2.web_acls) == 1
        assert len(wafv2.web_acls[waf_arn].user_pools) == 1
        assert user_pool["Arn"] in wafv2.web_acls[waf_arn].user_pools

    @pytest.mark.parametrize(
        "failed_resource_types, expected_albs, expected_user_pools",
        [
            ([], [ASSOCIATED_ALB_ARN], [ASSOCIATED_USER_POOL_ARN]),
            (["APPLICATION_LOAD_BALANCER"], [], [ASSOCIATED_USER_POOL_ARN]),
            (["COGNITO_USER_POOL"], [ASSOCIATED_ALB_ARN], []),
            (["APPLICATION_LOAD_BALANCER", "COGNITO_USER_POOL"], [], []),
        ],
    )
    @mock_aws
    def test_resource_lookup_errors_are_isolated(
        self, failed_resource_types, expected_albs, expected_user_pools
    ):
        """A failed resource type does not discard another type's associations."""
        wafv2 = WAFv2(set_mocked_aws_provider([AWS_REGION_EU_WEST_1]))
        acl = WebAclv2(
            arn="arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/test/12345678",
            name="test",
            id="12345678",
            albs=[],
            user_pools=[],
            region=AWS_REGION_EU_WEST_1,
        )
        with (
            Stubber(wafv2.regional_clients[acl.region]) as stubber,
            patch(
                "prowler.providers.aws.services.wafv2.wafv2_service.logger"
            ) as logger,
        ):
            for resource_type, arn in (
                ("APPLICATION_LOAD_BALANCER", ASSOCIATED_ALB_ARN),
                ("COGNITO_USER_POOL", ASSOCIATED_USER_POOL_ARN),
            ):
                parameters = {"WebACLArn": acl.arn, "ResourceType": resource_type}
                if resource_type in failed_resource_types:
                    stubber.add_client_error(
                        "list_resources_for_web_acl",
                        service_error_code="AccessDeniedException",
                        service_message="Association lookup denied",
                        expected_params=parameters,
                    )
                else:
                    stubber.add_response(
                        "list_resources_for_web_acl",
                        {"ResourceArns": [arn]},
                        parameters,
                    )

            wafv2._list_resources_for_web_acl(acl)
            stubber.assert_no_pending_responses()

        assert acl.albs == expected_albs
        assert acl.user_pools == expected_user_pools
        assert logger.error.call_count == len(failed_resource_types)
        for resource_type, logged_call in zip(
            failed_resource_types, logger.error.call_args_list
        ):
            assert resource_type in logged_call.args[0]
            assert "AccessDeniedException" in logged_call.args[0]

    @mock_aws
    def test_resource_lookups_with_no_associations(self):
        """Successful empty responses keep both association lists empty."""
        wafv2 = WAFv2(set_mocked_aws_provider([AWS_REGION_EU_WEST_1]))
        acl = WebAclv2(
            arn="arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/test/12345678",
            name="test",
            id="12345678",
            albs=[],
            user_pools=[],
            region=AWS_REGION_EU_WEST_1,
        )
        with Stubber(wafv2.regional_clients[acl.region]) as stubber:
            for resource_type in ("APPLICATION_LOAD_BALANCER", "COGNITO_USER_POOL"):
                stubber.add_response(
                    "list_resources_for_web_acl",
                    {"ResourceArns": []},
                    {"WebACLArn": acl.arn, "ResourceType": resource_type},
                )

            wafv2._list_resources_for_web_acl(acl)
            stubber.assert_no_pending_responses()

        assert acl.albs == []
        assert acl.user_pools == []

    @mock_aws
    def test_cloudfront_acl_does_not_list_regional_resources(self):
        """CloudFront associations must not use ListResourcesForWebACL."""
        wafv2 = WAFv2(set_mocked_aws_provider([AWS_REGION_US_EAST_1]))
        acl = WebAclv2(
            arn="arn:aws:wafv2:us-east-1:123456789012:global/webacl/test/12345678",
            name="test",
            id="12345678",
            albs=[],
            user_pools=[],
            region=AWS_REGION_US_EAST_1,
            scope=Scope.CLOUDFRONT,
        )
        with patch.object(
            wafv2.regional_clients[acl.region], "list_resources_for_web_acl"
        ) as list_resources:
            wafv2._list_resources_for_web_acl(acl)

        list_resources.assert_not_called()
        assert acl.albs == []
        assert acl.user_pools == []

    @mock_aws
    def test_list_tags(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_EU_WEST_1)
        waf = wafv2.create_web_acl(
            Scope="REGIONAL",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "idk",
            },
        )["Summary"]
        wafv2.tag_resource(
            ResourceARN=waf["ARN"], Tags=[{"Key": "Name", "Value": "my-web-acl"}]
        )
        waf_arn = waf["ARN"]
        # WAFv2 client for this test class
        aws = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws)
        assert len(wafv2.web_acls) == 1
        assert len(wafv2.web_acls[waf_arn].tags) == 1
        assert wafv2.web_acls[waf_arn].tags[0]["Key"] == "Name"
        assert wafv2.web_acls[waf_arn].tags[0]["Value"] == "my-web-acl"

    @mock_aws
    def test_get_web_acl(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_EU_WEST_1)
        waf = wafv2.create_web_acl(
            Scope="REGIONAL",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            Rules=[
                {
                    "Name": "rule-on",
                    "Priority": 1,
                    "Statement": {
                        "ByteMatchStatement": {
                            "SearchString": "test",
                            "FieldToMatch": {"UriPath": {}},
                            "TextTransformations": [{"Type": "NONE", "Priority": 0}],
                            "PositionalConstraint": "CONTAINS",
                        }
                    },
                    "VisibilityConfig": {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": "web-acl-test-metric",
                    },
                },
                {
                    "Name": "AWS-AWSManagedRulesPHPRuleSet",
                    "Priority": 2,
                    "Statement": {
                        "ManagedRuleGroupStatement": {
                            "VendorName": "AWS",
                            "Name": "AWSManagedRulesPHPRuleSet",
                            "Version": "Version_2.3",
                        }
                    },
                    "OverrideAction": {"None": {}},
                    "VisibilityConfig": {
                        "SampledRequestsEnabled": True,
                        "CloudWatchMetricsEnabled": True,
                        "MetricName": "php-rule-set",
                    },
                },
            ],
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "idk",
            },
        )["Summary"]

        waf_arn = waf["ARN"]
        # WAFv2 client for this test class
        aws = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        wafv2 = WAFv2(aws)
        assert len(wafv2.web_acls) == 1
        assert len(wafv2.web_acls[waf_arn].rules) == 2
        assert wafv2.web_acls[waf_arn].rules[0].name == "rule-on"
        assert wafv2.web_acls[waf_arn].rules[0].cloudwatch_metrics_enabled
        assert wafv2.web_acls[waf_arn].rules[0].managed_rule_group is None
        managed = wafv2.web_acls[waf_arn].rules[1].managed_rule_group
        assert managed.vendor_name == "AWS"
        assert managed.name == "AWSManagedRulesPHPRuleSet"
        assert managed.version == "Version_2.3"

    # CloudFront Web ACLs live in us-east-1, so their details must be fetched even when
    # us-east-1 is not among the audited regions.
    @mock_aws
    def test_cloudfront_web_acl_details_without_us_east_1_audited(self):
        wafv2 = client("wafv2", region_name=AWS_REGION_US_EAST_1)
        visibility = {
            "SampledRequestsEnabled": True,
            "CloudWatchMetricsEnabled": True,
            "MetricName": "web-acl-test-metric",
        }
        waf = wafv2.create_web_acl(
            Scope="CLOUDFRONT",
            Name="my-web-acl",
            DefaultAction={"Allow": {}},
            Rules=[
                {
                    "Name": "rule-on",
                    "Priority": 1,
                    "Action": {"Block": {}},
                    "Statement": {"GeoMatchStatement": {"CountryCodes": ["US"]}},
                    "VisibilityConfig": visibility,
                }
            ],
            VisibilityConfig=visibility,
            Tags=[{"Key": "Name", "Value": "my-web-acl"}],
        )["Summary"]
        wafv2.put_logging_configuration(
            LoggingConfiguration={
                "ResourceArn": waf["ARN"],
                "LogDestinationConfigs": [
                    f"arn:aws:logs:{AWS_REGION_US_EAST_1}:123456789012:log-group:aws-waf-logs-test"
                ],
            }
        )

        wafv2 = WAFv2(set_mocked_aws_provider([AWS_REGION_EU_WEST_1]))

        acl = wafv2.web_acls[waf["ARN"]]
        assert [rule.name for rule in acl.rules] == ["rule-on"]
        assert acl.tags == [{"Key": "Name", "Value": "my-web-acl"}]
        assert acl.logging_enabled
