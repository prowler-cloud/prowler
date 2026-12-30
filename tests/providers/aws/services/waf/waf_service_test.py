from unittest.mock import patch

import botocore

from prowler.providers.aws.services.waf.waf_service import (
    WAF,
    Predicate,
    Rule,
    RuleGroup,
    WAFRegional,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

# Mocking WAF Calls
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    """We have to mock every AWS API call using Boto3"""
    if operation_name == "ListWebACLs":
        return {
            "WebACLs": [
                {"WebACLId": "my-web-acl-id", "Name": "my-web-acl"},
            ]
        }
    if operation_name == "ListResourcesForWebACL":
        return {
            "ResourceArns": [
                "alb-arn",
            ]
        }
    if operation_name == "GetWebACL":
        return {
            "WebACL": {
                "Rules": [
                    {
                        "RuleId": "my-rule-id",
                        "Type": "REGULAR",
                    },
                    {
                        "RuleId": "my-rule-group-id",
                        "Type": "GROUP",
                    },
                ],
            }
        }
    if operation_name == "ListRules":
        return {
            "Rules": [
                {
                    "RuleId": "my-rule-id",
                    "Name": "my-rule",
                },
            ]
        }
    if operation_name == "GetRule":
        return {
            "Rule": {
                "RuleId": "my-rule-id",
                "Name": "my-rule",
                "Predicates": [
                    {
                        "Negated": False,
                        "Type": "IPMatch",
                        "DataId": "my-data-id",
                    }
                ],
            }
        }
    if operation_name == "ListRuleGroups":
        return {
            "RuleGroups": [
                {
                    "RuleGroupId": "my-rule-group-id",
                    "Name": "my-rule-group",
                },
            ]
        }
    if operation_name == "ListActivatedRulesInRuleGroup":
        return {
            "ActivatedRules": [
                {
                    "RuleId": "my-rule-id",
                },
            ]
        }
    if operation_name == "GetLoggingConfiguration":
        return {
            "LoggingConfiguration": {
                "ResourceArn": "arn:aws:waf:123456789012:webacl/my-web-acl-id",
                "LogDestinationConfigs": [
                    "arn:aws:firehose:us-east-1:123456789012:deliverystream/my-firehose"
                ],
                "RedactedFields": [],
                "ManagedByFirewallManager": False,
            }
        }
    if operation_name == "GetChangeToken":
        return {"ChangeToken": "my-change-token"}
    return make_api_call(self, operation_name, kwarg)


# Mock generate_regional_clients()
def mock_generate_regional_clients(provider, service):
    regional_client = provider._session.current_session.client(
        service, region_name=AWS_REGION_US_EAST_1
    )
    regional_client.region = AWS_REGION_US_EAST_1
    return {AWS_REGION_US_EAST_1: regional_client}


# Patch every AWS call using Boto3 and generate_regional_clients to have 1 client
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
class Test_WAF_Service:
    # Test WAF Global Service
    def test_service_global(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        assert waf.service == "waf"

    # Test WAF Global Client
    def test_client_global(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        for regional_client in waf.regional_clients.values():
            assert regional_client.__class__.__name__ == "WAF"

    # Test WAF Global Session
    def test__get_session___global(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        assert waf.session.__class__.__name__ == "Session"

    # Test WAF Global List Rules
    def test_list_rules(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        waf_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        assert waf.rules

    # Test WAF Global Get Rule
    def test_get_rule(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        waf_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        rule_arn = (
            f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id"
        )
        assert waf.rules == {
            rule_arn: Rule(
                arn=rule_arn,
                id="my-rule-id",
                name="my-rule",
                region=AWS_REGION_US_EAST_1,
                predicates=[
                    Predicate(negated=False, type="IPMatch", data_id="my-data-id")
                ],
            )
        }

    # Test WAF Global List Rule Groups
    def test_list_rule_groups(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        waf_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        assert waf.rule_groups

    # Test WAF Global Get Rule Groups
    def test_get_rule_groups(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        waf_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        rule_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rulegroup/my-rule-group-id"
        assert waf.rule_groups == {
            rule_arn: RuleGroup(
                arn=f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rulegroup/my-rule-group-id",
                id="my-rule-group-id",
                region=AWS_REGION_US_EAST_1,
                name="my-rule-group",
                rules=[
                    Rule(
                        arn=f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id",
                        id="my-rule-id",
                        region=AWS_REGION_US_EAST_1,
                        name="my-rule",
                        predicates=[
                            Predicate(
                                negated=False, type="IPMatch", data_id="my-data-id"
                            )
                        ],
                        tags=[],
                    )
                ],
            )
        }

    # Test WAF Global List Web ACLs
    def test_list_web_acls_waf_global(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        waf_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert len(waf.web_acls) == 1
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups

    # Test WAF Global Get Web ACL
    def test_get_web_acl(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        waf_arn = f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules == [
            Rule(
                arn=f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id",
                id="my-rule-id",
                region=AWS_REGION_US_EAST_1,
                name="my-rule",
                predicates=[
                    Predicate(negated=False, type="IPMatch", data_id="my-data-id")
                ],
                tags=[],
            )
        ]
        assert waf.web_acls[waf_arn].rule_groups == [
            RuleGroup(
                arn=f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rulegroup/my-rule-group-id",
                id="my-rule-group-id",
                region=AWS_REGION_US_EAST_1,
                name="my-rule-group",
                rules=[
                    Rule(
                        arn=f"arn:aws:waf:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id",
                        id="my-rule-id",
                        region=AWS_REGION_US_EAST_1,
                        name="my-rule",
                        predicates=[
                            Predicate(
                                negated=False, type="IPMatch", data_id="my-data-id"
                            )
                        ],
                        tags=[],
                    )
                ],
            )
        ]

    # Test WAFRegional Describe Web ACLs Resources
    def test_list_resources_for_web_acl(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert len(waf.web_acls) == 1
        assert len(waf.web_acls[waf_arn].albs) == 1
        assert "alb-arn" in waf.web_acls[waf_arn].albs

    # Test WAFRegional Service
    def test_service_regional(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        assert waf.service == "waf-regional"

    # Test WAFRegional Client
    def test_client_regional(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        for regional_client in waf.regional_clients.values():
            assert regional_client.__class__.__name__ == "WAFRegional"

    # Test WAFRegional Session
    def test__get_session___regional(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        assert waf.session.__class__.__name__ == "Session"

    # Test WAFRegional List Rules
    def test_list_regional_rules(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        assert waf.rules

    # Test WAFRegional Get Rule
    def test_get_regional_rule(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        rule_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id"
        assert waf.rules == {
            rule_arn: Rule(
                arn=rule_arn,
                id="my-rule-id",
                name="my-rule",
                region=AWS_REGION_US_EAST_1,
                predicates=[
                    Predicate(negated=False, type="IPMatch", data_id="my-data-id")
                ],
            )
        }

    # Test WAFRegional List Rule Groups
    def test_list_regional_rule_groups(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        assert waf.rule_groups

    # Test WAFRegional Get Rule Groups
    def test_get_regional_rule_groups(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups
        rule_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rulegroup/my-rule-group-id"
        assert waf.rule_groups == {
            rule_arn: RuleGroup(
                arn=f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rulegroup/my-rule-group-id",
                id="my-rule-group-id",
                region=AWS_REGION_US_EAST_1,
                name="my-rule-group",
                rules=[
                    Rule(
                        arn=f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id",
                        id="my-rule-id",
                        region=AWS_REGION_US_EAST_1,
                        name="my-rule",
                        predicates=[
                            Predicate(
                                negated=False, type="IPMatch", data_id="my-data-id"
                            )
                        ],
                        tags=[],
                    )
                ],
            )
        }

    # Test WAFRegional List Web ACLs
    def test_list__regionalweb_acls_waf(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert len(waf.web_acls) == 1
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules
        assert waf.web_acls[waf_arn].rule_groups

    # Test WAFRegional Get Web ACL
    def test_get_regional_web_acl(self):
        # WAF client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        waf_arn = f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:webacl/my-web-acl-id"
        assert waf.web_acls[waf_arn].name == "my-web-acl"
        assert waf.web_acls[waf_arn].region == AWS_REGION_US_EAST_1
        assert waf.web_acls[waf_arn].id == "my-web-acl-id"
        assert waf.web_acls[waf_arn].rules == [
            Rule(
                arn=f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id",
                id="my-rule-id",
                region=AWS_REGION_US_EAST_1,
                name="my-rule",
                predicates=[
                    Predicate(negated=False, type="IPMatch", data_id="my-data-id")
                ],
                tags=[],
            )
        ]
        assert waf.web_acls[waf_arn].rule_groups == [
            RuleGroup(
                arn=f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rulegroup/my-rule-group-id",
                id="my-rule-group-id",
                region=AWS_REGION_US_EAST_1,
                name="my-rule-group",
                rules=[
                    Rule(
                        arn=f"arn:aws:waf-regional:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:rule/my-rule-id",
                        id="my-rule-id",
                        region=AWS_REGION_US_EAST_1,
                        name="my-rule",
                        predicates=[
                            Predicate(
                                negated=False, type="IPMatch", data_id="my-data-id"
                            )
                        ],
                        tags=[],
                    )
                ],
            )
        ]


# Two-page responses for every list operation: page one carries a
# NextMarker, page two holds a second resource. Records every call so the
# tests can assert the marker from page one is passed on the second call.
paginated_calls = []


def mock_make_api_call_paginated(self, operation_name, kwarg):
    service = self.meta.service_model.service_name
    paginated_calls.append((service, operation_name, dict(kwarg)))
    second_page = kwarg.get("NextMarker") == "page-2-marker"
    page = {
        "ListRules": (
            "Rules",
            {"RuleId": "rule-2", "Name": "rule-2"},
            {"RuleId": "rule-1", "Name": "rule-1"},
        ),
        "ListRuleGroups": (
            "RuleGroups",
            {"RuleGroupId": "group-2", "Name": "group-2"},
            {"RuleGroupId": "group-1", "Name": "group-1"},
        ),
        "ListActivatedRulesInRuleGroup": (
            "ActivatedRules",
            {"RuleId": "rule-2"},
            {"RuleId": "rule-1"},
        ),
        "ListWebACLs": (
            "WebACLs",
            {"WebACLId": "acl-2", "Name": "acl-2"},
            {"WebACLId": "acl-1", "Name": "acl-1"},
        ),
    }
    if operation_name in page:
        key, second, first = page[operation_name]
        if second_page:
            return {key: [second]}
        return {key: [first], "NextMarker": "page-2-marker"}
    if operation_name == "GetRule":
        return {"Rule": {"Predicates": []}}
    if operation_name == "GetWebACL":
        return {"WebACL": {"Rules": []}}
    if operation_name == "GetLoggingConfiguration":
        return {"LoggingConfiguration": {"LogDestinationConfigs": []}}
    if operation_name == "ListResourcesForWebACL":
        return {"ResourceArns": []}
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_repeated_marker(self, operation_name, kwarg):
    paginated_calls.append(
        (self.meta.service_model.service_name, operation_name, dict(kwarg))
    )
    if operation_name == "ListWebACLs":
        # Same marker on every page: the loop must stop, not spin.
        return {
            "WebACLs": [{"WebACLId": "acl-1", "Name": "acl-1"}],
            "NextMarker": "stuck-marker",
        }
    if operation_name in ("ListRules", "ListRuleGroups"):
        return {"Rules": [], "RuleGroups": []}
    if operation_name == "ListActivatedRulesInRuleGroup":
        return {"ActivatedRules": []}
    if operation_name == "GetWebACL":
        return {"WebACL": {"Rules": []}}
    if operation_name == "GetLoggingConfiguration":
        return {"LoggingConfiguration": {"LogDestinationConfigs": []}}
    if operation_name == "ListResourcesForWebACL":
        return {"ResourceArns": []}
    return make_api_call(self, operation_name, kwarg)


@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call_paginated)
class Test_WAF_Service_Pagination:
    def assert_two_pages_collected(self, waf, service):
        assert {rule.id for rule in waf.rules.values()} == {"rule-1", "rule-2"}
        assert {group.id for group in waf.rule_groups.values()} == {
            "group-1",
            "group-2",
        }
        assert {acl.id for acl in waf.web_acls.values()} == {"acl-1", "acl-2"}
        for group in waf.rule_groups.values():
            assert [rule.id for rule in group.rules] == ["rule-1", "rule-2"]
        for operation in (
            "ListRules",
            "ListRuleGroups",
            "ListActivatedRulesInRuleGroup",
            "ListWebACLs",
        ):
            markers = [
                call[2].get("NextMarker")
                for call in paginated_calls
                if call[0] == service and call[1] == operation
            ]
            # Every list operation asked for page two with page one's marker.
            assert "page-2-marker" in markers
            assert None in markers

    def test_global_lists_follow_pagination(self):
        paginated_calls.clear()
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAF(aws_provider)
        self.assert_two_pages_collected(waf, "waf")

    def test_regional_lists_follow_pagination(self):
        paginated_calls.clear()
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        self.assert_two_pages_collected(waf, "waf-regional")


@patch(
    "botocore.client.BaseClient._make_api_call",
    new=mock_make_api_call_repeated_marker,
)
class Test_WAFRegional_Repeated_Marker:
    def test_repeated_marker_stops_the_loop(self):
        paginated_calls.clear()
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        waf = WAFRegional(aws_provider)
        assert {acl.id for acl in waf.web_acls.values()} == {"acl-1"}
        list_web_acl_calls = [
            call for call in paginated_calls if call[1] == "ListWebACLs"
        ]
        assert len(list_web_acl_calls) == 2
        assert list_web_acl_calls[1][2].get("NextMarker") == "stuck-marker"
