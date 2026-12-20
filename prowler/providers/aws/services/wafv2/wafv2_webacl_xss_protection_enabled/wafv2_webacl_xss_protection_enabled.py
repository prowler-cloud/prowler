import re
from typing import Optional

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.wafv2.wafv2_client import wafv2_client
from prowler.providers.aws.services.wafv2.wafv2_service import Rule

# Rules of the AWS Core rule set that inspect requests for cross-site scripting.
# They block by default.
COMMON_RULE_SET_XSS_RULES = (
    "CrossSiteScripting_BODY",
    "CrossSiteScripting_COOKIE",
    "CrossSiteScripting_QUERYARGUMENTS",
    "CrossSiteScripting_URIPATH",
)
# Added in static version 1.24 of the Core rule set; earlier versions do not have it.
COMMON_RULE_SET_HEADER_XSS_RULE = "CrossSiteScripting_HEADER"
COMMON_RULE_SET_HEADER_XSS_MIN_VERSION = (1, 24)


class wafv2_webacl_xss_protection_enabled(Check):
    """Check that each WAFv2 Web ACL has an enabled rule that blocks XSS requests.

    A Web ACL passes when it has a custom XssMatchStatement rule set to Block, an
    active XSS rule of the AWS Core rule set, or a customer rule group with an
    enabled XSS rule set to Block. Web ACLs whose configuration could not be read
    are skipped, as are Web ACLs without protection that reference a rule group
    that could not be read, because their protection cannot be determined.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check for every WAFv2 Web ACL.

        Returns:
            list[Check_Report_AWS]: One finding per Web ACL that could be evaluated.
        """
        findings = []
        for web_acl in wafv2_client.web_acls.values():
            if not web_acl.rules_retrieved:
                continue

            rules = web_acl.rules + web_acl.rule_groups
            protections = [
                protection
                for protection in (self._describe_protection(rule) for rule in rules)
                if protection
            ]

            report = Check_Report_AWS(metadata=self.metadata(), resource=web_acl)
            if protections:
                report.status = "PASS"
                report.status_extended = f"AWS WAFv2 Web ACL {web_acl.name} blocks cross-site scripting (XSS) requests through: {', '.join(protections)}."
            elif any(
                rule.rule_group_reference
                and not rule.rule_group_reference.rules_retrieved
                and not rule.overridden_to_count
                for rule in rules
            ):
                # A rule group we could not read, and that is not in Count mode, may hold the protection.
                continue
            else:
                report.status = "FAIL"
                report.status_extended = f"AWS WAFv2 Web ACL {web_acl.name} does not have any enabled rule that blocks cross-site scripting (XSS) requests."
            findings.append(report)

        return findings

    @staticmethod
    def _describe_protection(rule: Rule) -> Optional[str]:
        """Describe the XSS protection a Web ACL rule provides.

        Args:
            rule: A rule or rule group reference of the Web ACL.

        Returns:
            Optional[str]: A description of the protection, or None if the rule
            does not block XSS requests.
        """
        if rule.xss_match_statement and rule.action == "Block":
            return f"rule {rule.name}"

        if rule.overridden_to_count:
            return None

        managed = rule.managed_rule_group
        if (
            managed
            and managed.vendor_name == "AWS"
            and managed.name == "AWSManagedRulesCommonRuleSet"
        ):
            xss_rules = COMMON_RULE_SET_XSS_RULES
            if wafv2_webacl_xss_protection_enabled._has_header_xss_rule(
                managed.version
            ):
                xss_rules += (COMMON_RULE_SET_HEADER_XSS_RULE,)
            active = [
                xss_rule
                for xss_rule in xss_rules
                if xss_rule not in managed.excluded_rules
                and managed.rule_action_overrides.get(xss_rule, "Block") == "Block"
            ]
            if active:
                return f"managed rule group {managed.vendor_name}/{managed.name} ({', '.join(active)})"

        group = rule.rule_group_reference
        if group and group.rules_retrieved:
            for inner in group.rules:
                action = group.rule_action_overrides.get(inner.name) or inner.action
                if (
                    inner.xss_match_statement
                    and inner.name not in group.excluded_rules
                    and action == "Block"
                ):
                    return f"rule group {group.arn}"

        return None

    @staticmethod
    def _has_header_xss_rule(version: str) -> bool:
        """Check whether a pinned Core rule set version includes CrossSiteScripting_HEADER.

        Args:
            version: The Version of the ManagedRuleGroupStatement, such as "Version_1.24".

        Returns:
            bool: True for Version_1.24 or later. False when no version is pinned,
            because the default version AWS applies is not known here.
        """
        match = re.fullmatch(r"Version_(\d+)\.(\d+)", version)
        return bool(match) and (
            tuple(int(part) for part in match.groups())
            >= COMMON_RULE_SET_HEADER_XSS_MIN_VERSION
        )
