from unittest import mock

import pytest

from prowler.providers.aws.services.wafv2.wafv2_service import (
    ManagedRuleGroup,
    Rule,
    RuleGroupReference,
    WebAclv2,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_PATH = "prowler.providers.aws.services.wafv2.wafv2_webacl_xss_protection_enabled.wafv2_webacl_xss_protection_enabled"
WEB_ACL_ARN = f"arn:aws:wafv2:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:regional/webacl/test-acl/abc"
OTHER_WEB_ACL_ARN = f"arn:aws:wafv2:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:regional/webacl/other-acl/def"
RULE_GROUP_ARN = f"arn:aws:wafv2:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:regional/rulegroup/my-group/123"
XSS_RULES = [
    "CrossSiteScripting_BODY",
    "CrossSiteScripting_COOKIE",
    "CrossSiteScripting_QUERYARGUMENTS",
    "CrossSiteScripting_URIPATH",
]
PASS_PREFIX = "AWS WAFv2 Web ACL test-acl has enabled rules that block cross-site scripting (XSS) requests:"
FAIL_MESSAGE = "AWS WAFv2 Web ACL test-acl does not have any enabled rule that blocks cross-site scripting (XSS) requests."


def _web_acl(rules=None, rule_groups=None, rules_retrieved=True, name="test-acl"):
    return WebAclv2(
        arn=WEB_ACL_ARN if name == "test-acl" else OTHER_WEB_ACL_ARN,
        name=name,
        id="abc" if name == "test-acl" else "def",
        albs=[],
        user_pools=[],
        region=AWS_REGION_US_EAST_1,
        tags=[],
        rules=rules or [],
        rule_groups=rule_groups or [],
        rules_retrieved=rules_retrieved,
    )


def _common_rule_set(
    vendor="AWS",
    name="AWSManagedRulesCommonRuleSet",
    overrides=None,
    excluded=None,
    overridden_to_count=False,
    version="",
    effective_version="Version_1.23",
):
    return Rule(
        name=f"{vendor}-{name}",
        overridden_to_count=overridden_to_count,
        managed_rule_group=ManagedRuleGroup(
            vendor_name=vendor,
            name=name,
            version=version,
            effective_version=version or effective_version,
            rule_action_overrides=overrides or {},
            excluded_rules=excluded or [],
        ),
    )


def _custom_group(
    inner_rules,
    retrieved=True,
    overridden_to_count=False,
    overrides=None,
    excluded=None,
):
    return Rule(
        name="my-group-reference",
        overridden_to_count=overridden_to_count,
        rule_group_reference=RuleGroupReference(
            arn=RULE_GROUP_ARN,
            rules=inner_rules,
            rules_retrieved=retrieved,
            rule_action_overrides=overrides or {},
            excluded_rules=excluded or [],
        ),
    )


def _run_check(web_acls):
    wafv2_client = mock.MagicMock()
    wafv2_client.web_acls = {acl.arn: acl for acl in web_acls}

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_US_EAST_1]),
        ),
        mock.patch(f"{CHECK_PATH}.wafv2_client", new=wafv2_client),
    ):
        from prowler.providers.aws.services.wafv2.wafv2_webacl_xss_protection_enabled.wafv2_webacl_xss_protection_enabled import (
            wafv2_webacl_xss_protection_enabled,
        )

        return wafv2_webacl_xss_protection_enabled().execute()


def _assert_single(result, status, message):
    assert len(result) == 1
    assert result[0].status == status
    assert result[0].status_extended == message
    assert result[0].resource_id == "abc"
    assert result[0].resource_arn == WEB_ACL_ARN
    assert result[0].region == AWS_REGION_US_EAST_1


def _xss_rule(action, name="my-rule"):
    return Rule(name=name, action=action, xss_match_statement=True)


class Test_wafv2_webacl_xss_protection_enabled:
    def test_no_web_acls(self):
        assert _run_check([]) == []

    def test_web_acl_rules_not_retrieved(self):
        assert _run_check([_web_acl(rules_retrieved=False)]) == []

    def test_web_acl_without_rules(self):
        _assert_single(_run_check([_web_acl()]), "FAIL", FAIL_MESSAGE)

    def test_unrelated_rule_fails(self):
        result = _run_check([_web_acl([Rule(name="other", action="Block")])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_custom_xss_rule_block(self):
        result = _run_check([_web_acl([_xss_rule("Block")])])
        _assert_single(result, "PASS", f"{PASS_PREFIX} rule my-rule.")

    @pytest.mark.parametrize("action", ["Count", "Allow", "Captcha", "Challenge"])
    def test_custom_xss_rule_not_blocking(self, action):
        result = _run_check([_web_acl([_xss_rule(action)])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_common_rule_set_default(self):
        result = _run_check([_web_acl([_common_rule_set()])])
        _assert_single(
            result,
            "PASS",
            f"{PASS_PREFIX} managed rule group AWS/AWSManagedRulesCommonRuleSet ({', '.join(XSS_RULES)}).",
        )

    def test_common_rule_set_overridden_to_count(self):
        result = _run_check([_web_acl([_common_rule_set(overridden_to_count=True)])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_common_rule_set_all_xss_rules_disabled(self):
        rule = _common_rule_set(
            excluded=[XSS_RULES[0]],
            overrides={
                XSS_RULES[1]: "Count",
                XSS_RULES[2]: "Allow",
                XSS_RULES[3]: "Captcha",
            },
        )
        _assert_single(_run_check([_web_acl([rule])]), "FAIL", FAIL_MESSAGE)

    def test_common_rule_set_one_xss_rule_active(self):
        rule = _common_rule_set(
            excluded=[XSS_RULES[0], XSS_RULES[1]],
            overrides={XSS_RULES[2]: "Count"},
        )
        result = _run_check([_web_acl([rule])])
        _assert_single(
            result,
            "PASS",
            f"{PASS_PREFIX} managed rule group AWS/AWSManagedRulesCommonRuleSet (CrossSiteScripting_URIPATH).",
        )

    @pytest.mark.parametrize(
        "version, effective_version",
        [
            ("Version_1.24", None),
            ("Version_2.0", None),
            ("", "Version_1.24"),
        ],
    )
    def test_common_rule_set_header_xss_rule_active_from_version_1_24(
        self, version, effective_version
    ):
        rule = _common_rule_set(
            excluded=XSS_RULES, version=version, effective_version=effective_version
        )
        _assert_single(
            _run_check([_web_acl([rule])]),
            "PASS",
            f"{PASS_PREFIX} managed rule group AWS/AWSManagedRulesCommonRuleSet (CrossSiteScripting_HEADER).",
        )

    @pytest.mark.parametrize(
        "version, effective_version",
        [
            ("Version_1.23", None),
            ("Version_1.9", None),
            ("", "Version_1.23_PLUS_RC_COUNT"),
            ("", ""),
        ],
    )
    def test_common_rule_set_header_xss_rule_not_blocking_before_version_1_24(
        self, version, effective_version
    ):
        rule = _common_rule_set(
            excluded=XSS_RULES, version=version, effective_version=effective_version
        )
        _assert_single(_run_check([_web_acl([rule])]), "FAIL", FAIL_MESSAGE)

    def test_common_rule_set_unresolved_version_with_only_header_left(self):
        rule = _common_rule_set(excluded=XSS_RULES, effective_version=None)
        assert _run_check([_web_acl([rule])]) == []

    def test_common_rule_set_unresolved_version_with_header_disabled(self):
        rule = _common_rule_set(
            excluded=XSS_RULES,
            overrides={"CrossSiteScripting_HEADER": "Count"},
            effective_version=None,
        )
        _assert_single(_run_check([_web_acl([rule])]), "FAIL", FAIL_MESSAGE)

    def test_common_rule_set_unresolved_version_with_other_xss_rules(self):
        rule = _common_rule_set(effective_version=None)
        _assert_single(
            _run_check([_web_acl([rule])]),
            "PASS",
            f"{PASS_PREFIX} managed rule group AWS/AWSManagedRulesCommonRuleSet ({', '.join(XSS_RULES)}).",
        )

    def test_common_rule_set_override_to_block_stays_active(self):
        rule = _common_rule_set(
            excluded=XSS_RULES[1:], overrides={XSS_RULES[0]: "Block"}
        )
        result = _run_check([_web_acl([rule])])
        _assert_single(
            result,
            "PASS",
            f"{PASS_PREFIX} managed rule group AWS/AWSManagedRulesCommonRuleSet (CrossSiteScripting_BODY).",
        )

    def test_other_vendor_rule_group_with_same_name(self):
        rule = _common_rule_set(vendor="ThirdParty")
        _assert_single(_run_check([_web_acl([rule])]), "FAIL", FAIL_MESSAGE)

    def test_other_aws_managed_rule_group(self):
        rule = _common_rule_set(name="AWSManagedRulesSQLiRuleSet")
        _assert_single(_run_check([_web_acl([rule])]), "FAIL", FAIL_MESSAGE)

    def test_common_rule_set_from_firewall_manager(self):
        result = _run_check([_web_acl(rule_groups=[_common_rule_set()])])
        _assert_single(
            result,
            "PASS",
            f"{PASS_PREFIX} managed rule group AWS/AWSManagedRulesCommonRuleSet ({', '.join(XSS_RULES)}).",
        )

    def test_customer_rule_group_with_xss_block(self):
        group = _custom_group([_xss_rule("Block", "inner")])
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "PASS", f"{PASS_PREFIX} rule group {RULE_GROUP_ARN}.")

    def test_customer_rule_group_overridden_to_count(self):
        group = _custom_group([_xss_rule("Block", "inner")], overridden_to_count=True)
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_customer_rule_group_inner_rule_excluded(self):
        group = _custom_group([_xss_rule("Block", "inner")], excluded=["inner"])
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_customer_rule_group_inner_rule_overridden_to_count(self):
        group = _custom_group(
            [_xss_rule("Block", "inner")], overrides={"inner": "Count"}
        )
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_customer_rule_group_inner_rule_overridden_to_block(self):
        group = _custom_group(
            [_xss_rule("Count", "inner")], overrides={"inner": "Block"}
        )
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "PASS", f"{PASS_PREFIX} rule group {RULE_GROUP_ARN}.")

    def test_customer_rule_group_inner_xss_rule_counting(self):
        group = _custom_group([_xss_rule("Count", "inner")])
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_customer_rule_group_without_xss_rule(self):
        group = _custom_group([Rule(name="inner", action="Block")])
        result = _run_check([_web_acl(rule_groups=[group])])
        _assert_single(result, "FAIL", FAIL_MESSAGE)

    def test_unretrieved_rule_group_without_other_protection(self):
        group = _custom_group([], retrieved=False)
        assert _run_check([_web_acl(rule_groups=[group])]) == []

    def test_unretrieved_rule_group_overridden_to_count_fails(self):
        group = _custom_group([], retrieved=False, overridden_to_count=True)
        _assert_single(
            _run_check([_web_acl(rule_groups=[group])]), "FAIL", FAIL_MESSAGE
        )

    def test_unretrieved_rule_group_with_custom_xss_rule(self):
        group = _custom_group([], retrieved=False)
        result = _run_check([_web_acl([_xss_rule("Block")], rule_groups=[group])])
        _assert_single(result, "PASS", f"{PASS_PREFIX} rule my-rule.")

    def test_multiple_sources_listed_in_order(self):
        result = _run_check(
            [
                _web_acl(
                    [_xss_rule("Block"), _common_rule_set(excluded=XSS_RULES[1:3])],
                    rule_groups=[_custom_group([_xss_rule("Block", "inner")])],
                )
            ]
        )
        _assert_single(
            result,
            "PASS",
            f"{PASS_PREFIX} rule my-rule, managed rule group AWS/AWSManagedRulesCommonRuleSet (CrossSiteScripting_BODY, CrossSiteScripting_URIPATH), rule group {RULE_GROUP_ARN}.",
        )

    def test_two_web_acls(self):
        result = _run_check(
            [
                _web_acl([_xss_rule("Block")]),
                _web_acl([Rule(name="other", action="Block")], name="other-acl"),
            ]
        )
        assert len(result) == 2
        passing = next(r for r in result if r.resource_arn == WEB_ACL_ARN)
        failing = next(r for r in result if r.resource_arn == OTHER_WEB_ACL_ARN)
        assert passing.status == "PASS"
        assert passing.resource_id == "abc"
        assert failing.status == "FAIL"
        assert failing.resource_id == "def"
        assert failing.status_extended == (
            "AWS WAFv2 Web ACL other-acl does not have any enabled rule that blocks cross-site scripting (XSS) requests."
        )
