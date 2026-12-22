from unittest.mock import patch

import botocore
import pytest
from boto3 import client, resource
from moto import mock_aws

from prowler.providers.aws.services.wafv2.wafv2_service import WAFv2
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


XSS_ACL_ARN = (
    f"arn:aws:wafv2:{AWS_REGION_US_EAST_1}:123456789012:regional/webacl/xss-acl/xss-1"
)
XSS_RULE_GROUP_ARN = (
    f"arn:aws:wafv2:{AWS_REGION_US_EAST_1}:123456789012:regional/rulegroup/xss-rg/rg-1"
)
VISIBILITY = {
    "SampledRequestsEnabled": True,
    "CloudWatchMetricsEnabled": True,
    "MetricName": "metric",
}
XSS_STATEMENT = {
    "XssMatchStatement": {
        "FieldToMatch": {"Body": {}},
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
    }
}


def _xss_web_acl(rules, fms_pre=None, fms_post=None):
    return {
        "WebACL": {
            "Name": "xss-acl",
            "Id": "xss-1",
            "ARN": XSS_ACL_ARN,
            "Rules": rules,
            "PreProcessFirewallManagerRuleGroups": fms_pre or [],
            "PostProcessFirewallManagerRuleGroups": fms_post or [],
        }
    }


def _patch_xss_api(get_web_acl, get_rule_group=None, default_version_response=None):
    """Return a _make_api_call replacement serving a fixed ACL and rule group."""

    def mock_make_api_call(self, operation_name, kwarg):
        if operation_name == "ListWebACLs" and kwarg.get("Scope") == "REGIONAL":
            return {
                "WebACLs": [
                    {"Name": "xss-acl", "Id": "xss-1", "ARN": XSS_ACL_ARN},
                ]
            }
        if operation_name == "ListWebACLs":
            return {"WebACLs": []}
        if operation_name == "GetWebACL":
            if isinstance(get_web_acl, Exception):
                raise get_web_acl
            return get_web_acl
        if operation_name == "GetRuleGroup":
            if isinstance(get_rule_group, Exception):
                raise get_rule_group
            mock_make_api_call.rule_group_calls.append(kwarg)
            return get_rule_group
        if operation_name == "ListAvailableManagedRuleGroupVersions":
            mock_make_api_call.version_calls.append(kwarg)
            if isinstance(default_version_response, Exception):
                raise default_version_response
            return default_version_response or {"Versions": []}
        return orig(self, operation_name, kwarg)

    mock_make_api_call.rule_group_calls = []
    mock_make_api_call.version_calls = []
    return mock_make_api_call


class Test_WAFv2_XSS_Collection:
    def _collect(self, mock_call):
        with patch("botocore.client.BaseClient._make_api_call", new=mock_call):
            return WAFv2(set_mocked_aws_provider([AWS_REGION_US_EAST_1]))

    @mock_aws
    def test_rules_parsed_for_xss_detection(self):
        rules = [
            {
                "Name": "and-xss",
                "Priority": 1,
                "Statement": {
                    "AndStatement": {
                        "Statements": [
                            {"GeoMatchStatement": {"CountryCodes": ["US"]}},
                            {"OrStatement": {"Statements": [XSS_STATEMENT]}},
                        ]
                    }
                },
                "Action": {"Block": {}},
                "VisibilityConfig": VISIBILITY,
            },
            {
                "Name": "not-xss",
                "Priority": 2,
                "Statement": {"NotStatement": {"Statement": XSS_STATEMENT}},
                "Action": {"Block": {}},
                "VisibilityConfig": VISIBILITY,
            },
            {
                "Name": "AWS-AWSManagedRulesCommonRuleSet",
                "Priority": 3,
                "Statement": {
                    "ManagedRuleGroupStatement": {
                        "VendorName": "AWS",
                        "Name": "AWSManagedRulesCommonRuleSet",
                        "RuleActionOverrides": [
                            {
                                "Name": "CrossSiteScripting_BODY",
                                "ActionToUse": {"Count": {}},
                            }
                        ],
                        "ExcludedRules": [{"Name": "CrossSiteScripting_COOKIE"}],
                        "ScopeDownStatement": XSS_STATEMENT,
                    }
                },
                "OverrideAction": {"Count": {}},
                "VisibilityConfig": VISIBILITY,
            },
        ]
        wafv2 = self._collect(_patch_xss_api(_xss_web_acl(rules)))
        acl = wafv2.web_acls[XSS_ACL_ARN]

        assert acl.rules_retrieved is True
        and_xss, not_xss, managed = acl.rules
        assert and_xss.xss_match_statement is True
        assert and_xss.action == "Block"
        assert not_xss.xss_match_statement is False
        assert managed.xss_match_statement is False
        assert managed.overridden_to_count is True
        assert managed.managed_rule_group.rule_action_overrides == {
            "CrossSiteScripting_BODY": "Count"
        }
        assert managed.managed_rule_group.excluded_rules == [
            "CrossSiteScripting_COOKIE"
        ]

    @mock_aws
    def test_firewall_manager_groups_keep_managed_rule_group(self):
        fms = {
            "Name": "fms-group",
            "FirewallManagerStatement": {
                "ManagedRuleGroupStatement": {
                    "VendorName": "AWS",
                    "Name": "AWSManagedRulesCommonRuleSet",
                }
            },
            "OverrideAction": {"None": {}},
            "VisibilityConfig": VISIBILITY,
        }
        wafv2 = self._collect(_patch_xss_api(_xss_web_acl([], [fms], [fms])))
        acl = wafv2.web_acls[XSS_ACL_ARN]

        assert len(acl.rule_groups) == 2
        for group in acl.rule_groups:
            assert group.managed_rule_group.name == "AWSManagedRulesCommonRuleSet"
            assert group.overridden_to_count is False

    @mock_aws
    def test_rule_group_reference_rules_are_retrieved(self):
        rules = [
            {
                "Name": "custom-group",
                "Priority": 1,
                "Statement": {
                    "RuleGroupReferenceStatement": {
                        "ARN": XSS_RULE_GROUP_ARN,
                        "RuleActionOverrides": [
                            {"Name": "xss-rule", "ActionToUse": {"Count": {}}}
                        ],
                    }
                },
                "OverrideAction": {"None": {}},
                "VisibilityConfig": VISIBILITY,
            }
        ]
        group = {
            "RuleGroup": {
                "Name": "xss-rg",
                "Rules": [
                    {
                        "Name": "xss-rule",
                        "Priority": 1,
                        "Statement": XSS_STATEMENT,
                        "Action": {"Block": {}},
                        "VisibilityConfig": VISIBILITY,
                    }
                ],
            }
        }
        mock_call = _patch_xss_api(_xss_web_acl(rules), group)
        wafv2 = self._collect(mock_call)
        acl = wafv2.web_acls[XSS_ACL_ARN]

        assert acl.rules == []
        reference = acl.rule_groups[0].rule_group_reference
        assert mock_call.rule_group_calls == [{"ARN": XSS_RULE_GROUP_ARN}]
        assert reference.arn == XSS_RULE_GROUP_ARN
        assert reference.rule_action_overrides == {"xss-rule": "Count"}
        assert reference.rules_retrieved is True
        assert reference.rules[0].xss_match_statement is True
        assert reference.rules[0].action == "Block"

    @mock_aws
    def test_shared_rule_group_is_fetched_once(self):
        reference_rule = {
            "Statement": {"RuleGroupReferenceStatement": {"ARN": XSS_RULE_GROUP_ARN}},
            "OverrideAction": {"None": {}},
            "VisibilityConfig": VISIBILITY,
        }
        rules = [
            {**reference_rule, "Name": "group-a", "Priority": 1},
            {**reference_rule, "Name": "group-b", "Priority": 2},
        ]
        group = {"RuleGroup": {"Name": "xss-rg", "Rules": []}}
        mock_call = _patch_xss_api(_xss_web_acl(rules), group)
        acl = self._collect(mock_call).web_acls[XSS_ACL_ARN]

        assert mock_call.rule_group_calls == [{"ARN": XSS_RULE_GROUP_ARN}]
        assert all(
            rule.rule_group_reference.rules_retrieved for rule in acl.rule_groups
        )

    @mock_aws
    def test_rule_group_reference_error_leaves_rules_unretrieved(self):
        rules = [
            {
                "Name": "custom-group",
                "Priority": 1,
                "Statement": {
                    "RuleGroupReferenceStatement": {"ARN": XSS_RULE_GROUP_ARN}
                },
                "OverrideAction": {"None": {}},
                "VisibilityConfig": VISIBILITY,
            }
        ]
        error = botocore.exceptions.ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
            "GetRuleGroup",
        )
        wafv2 = self._collect(_patch_xss_api(_xss_web_acl(rules), error))
        acl = wafv2.web_acls[XSS_ACL_ARN]

        reference = acl.rule_groups[0].rule_group_reference
        assert acl.rules_retrieved is True
        assert reference.rules_retrieved is False
        assert reference.rules == []

    @mock_aws
    def test_unpinned_managed_rule_group_resolves_default_version_once(self):
        def crs(name, priority, version=None):
            statement = {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}
            if version:
                statement["Version"] = version
            return {
                "Name": name,
                "Priority": priority,
                "Statement": {"ManagedRuleGroupStatement": statement},
                "OverrideAction": {"None": {}},
                "VisibilityConfig": VISIBILITY,
            }

        rules = [crs("crs-a", 1), crs("crs-b", 2), crs("crs-pinned", 3, "Version_1.24")]
        mock_call = _patch_xss_api(
            _xss_web_acl(rules),
            default_version_response={
                "CurrentDefaultVersion": "Version_1.23_PLUS_RC_COUNT"
            },
        )
        acl = self._collect(mock_call).web_acls[XSS_ACL_ARN]

        assert mock_call.version_calls == [
            {
                "VendorName": "AWS",
                "Name": "AWSManagedRulesCommonRuleSet",
                "Scope": "REGIONAL",
                "Limit": 1,
            }
        ]
        unpinned_a, unpinned_b, pinned = (rule.managed_rule_group for rule in acl.rules)
        assert unpinned_a.effective_version == "Version_1.23_PLUS_RC_COUNT"
        assert unpinned_b.effective_version == "Version_1.23_PLUS_RC_COUNT"
        assert pinned.effective_version == "Version_1.24"

    @pytest.mark.parametrize(
        "response, expected",
        [
            ({"Versions": []}, ""),
            (
                botocore.exceptions.ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
                    "ListAvailableManagedRuleGroupVersions",
                ),
                None,
            ),
        ],
    )
    @mock_aws
    def test_default_version_unversioned_or_unreadable(self, response, expected):
        rules = [
            {
                "Name": "crs",
                "Priority": 1,
                "Statement": {
                    "ManagedRuleGroupStatement": {
                        "VendorName": "AWS",
                        "Name": "AWSManagedRulesCommonRuleSet",
                    }
                },
                "OverrideAction": {"None": {}},
                "VisibilityConfig": VISIBILITY,
            }
        ]
        mock_call = _patch_xss_api(
            _xss_web_acl(rules), default_version_response=response
        )
        acl = self._collect(mock_call).web_acls[XSS_ACL_ARN]

        assert acl.rules[0].managed_rule_group.effective_version == expected

    @mock_aws
    def test_get_web_acl_failure_leaves_rules_unretrieved(self):
        error = botocore.exceptions.ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
            "GetWebACL",
        )
        wafv2 = self._collect(_patch_xss_api(error))

        assert wafv2.web_acls[XSS_ACL_ARN].rules_retrieved is False

    @mock_aws
    def test_get_web_acl_without_web_acl_leaves_rules_unretrieved(self):
        wafv2 = self._collect(_patch_xss_api({}))

        assert wafv2.web_acls[XSS_ACL_ARN].rules_retrieved is False
