from enum import Enum
from typing import Optional

from botocore.exceptions import ClientError
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class WAFv2(AWSService):
    def __init__(self, provider):
        # AWS WAFv2 is available globally for CloudFront distributions, but you must use the Region US East (N. Virginia) to create your web ACL.
        region = "us-east-1" if provider.identity.partition == "aws" else None
        super().__init__(__class__.__name__, provider, region=region)
        self.web_acls = {}
        if self.audited_partition == "aws":
            self._list_web_acls_global()
        self.__threading_call__(self._list_web_acls_regional)
        self.__threading_call__(self._get_web_acl, self.web_acls.values())
        self._get_rule_groups()
        self._get_default_managed_rule_group_versions()
        self.__threading_call__(
            self._list_resources_for_web_acl, self.web_acls.values()
        )
        self.__threading_call__(self._get_logging_configuration, self.web_acls.values())
        self.__threading_call__(self._list_tags, self.web_acls.values())

    def _paginate_web_acls(self, client, scope):
        """Yield every Web ACL summary in the given scope, following NextMarker to the last page."""
        # WAFv2 ships no botocore paginator; the seen set stops an API that repeats a marker.
        kwargs = {"Scope": scope}
        seen_markers = set()
        while True:
            response = client.list_web_acls(**kwargs)
            yield from response.get("WebACLs", [])
            next_marker = response.get("NextMarker")
            if not next_marker:
                break
            if next_marker in seen_markers:
                logger.error(
                    f"WAFv2 - ListWebACLs pagination loop detected at marker {next_marker} for scope {scope}"
                )
                break
            seen_markers.add(next_marker)
            kwargs["NextMarker"] = next_marker

    def _list_web_acls_global(self):
        """List CLOUDFRONT-scoped Web ACLs and populate the web_acls dictionary."""
        logger.info("WAFv2 - Listing Global Web ACLs...")
        try:
            for wafv2 in self._paginate_web_acls(self.client, "CLOUDFRONT"):
                if not self.audit_resources or (
                    is_resource_filtered(wafv2["ARN"], self.audit_resources)
                ):
                    arn = wafv2["ARN"]
                    self.web_acls[arn] = WebAclv2(
                        arn=arn,
                        name=wafv2["Name"],
                        id=wafv2["Id"],
                        albs=[],
                        user_pools=[],
                        scope=Scope.CLOUDFRONT,
                        region=self.region,
                    )
        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_web_acls_regional(self, regional_client):
        """List REGIONAL-scoped Web ACLs for the given region and populate the web_acls dictionary."""
        logger.info("WAFv2 - Listing Regional Web ACLs...")
        try:
            for wafv2 in self._paginate_web_acls(regional_client, "REGIONAL"):
                if not self.audit_resources or (
                    is_resource_filtered(wafv2["ARN"], self.audit_resources)
                ):
                    arn = wafv2["ARN"]
                    self.web_acls[arn] = WebAclv2(
                        arn=arn,
                        name=wafv2["Name"],
                        id=wafv2["Id"],
                        albs=[],
                        user_pools=[],
                        scope=Scope.REGIONAL,
                        region=regional_client.region,
                    )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_client_for_web_acl(self, acl):
        """Return the client that serves the Web ACL's scope.

        CLOUDFRONT-scoped Web ACLs are only reachable through us-east-1, which is
        self.client and may not be an audited region in regional_clients.
        """
        if acl.scope == Scope.CLOUDFRONT:
            return self.client
        return self.regional_clients[acl.region]

    def _get_logging_configuration(self, acl):
        logger.info("WAFv2 - Get Logging Configuration...")
        try:
            logging_enabled = self._get_client_for_web_acl(
                acl
            ).get_logging_configuration(ResourceArn=acl.arn)
            acl.logging_enabled = bool(
                logging_enabled["LoggingConfiguration"]["LogDestinationConfigs"]
            )

        except ClientError as error:
            if error.response["Error"]["Code"] == "WAFNonexistentItemException":
                logger.warning(
                    f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
            else:
                logger.error(
                    f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
        except Exception as error:
            logger.error(
                f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_resources_for_web_acl(self, acl):
        logger.info("WAFv2 - Describing resources...")
        try:
            if acl.scope == Scope.REGIONAL:
                for resource in self.regional_clients[
                    acl.region
                ].list_resources_for_web_acl(
                    WebACLArn=acl.arn, ResourceType="APPLICATION_LOAD_BALANCER"
                )[
                    "ResourceArns"
                ]:
                    acl.albs.append(resource)

                for resource in self.regional_clients[
                    acl.region
                ].list_resources_for_web_acl(
                    WebACLArn=acl.arn, ResourceType="COGNITO_USER_POOL"
                )[
                    "ResourceArns"
                ]:
                    acl.user_pools.append(resource)

        except Exception as error:
            logger.error(
                f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_web_acl(self, acl: str):
        logger.info("WAFv2 - Getting Web ACL...")
        try:
            get_web_acl = self._get_client_for_web_acl(acl).get_web_acl(
                Name=acl.name, Scope=acl.scope.value, Id=acl.id
            )

            try:
                web_acl = get_web_acl.get("WebACL")
                if web_acl is None:
                    logger.error(
                        f"{acl.region} -- GetWebACL returned no WebACL for {acl.arn}"
                    )
                    return

                for rule in web_acl.get("Rules", []):
                    new_rule = self._build_rule(rule, rule.get("Statement", {}))
                    if new_rule.rule_group_reference:
                        acl.rule_groups.append(new_rule)
                    else:
                        acl.rules.append(new_rule)

                firewall_manager_managed_rg = web_acl.get(
                    "PreProcessFirewallManagerRuleGroups", []
                ) + web_acl.get("PostProcessFirewallManagerRuleGroups", [])

                for rule in firewall_manager_managed_rg:
                    acl.rule_groups.append(
                        self._build_rule(rule, rule.get("FirewallManagerStatement", {}))
                    )

                acl.rules_retrieved = True

            except Exception as error:
                logger.error(
                    f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        except Exception as error:
            logger.error(
                f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    @staticmethod
    def _contains_xss_match(statement: dict) -> bool:
        """Check whether a statement is, or ANDs/ORs in, an XssMatchStatement.

        Args:
            statement: WAFv2 statement dictionary.

        Returns:
            True if an XssMatchStatement is reachable through And/Or statements only.
        """
        if "XssMatchStatement" in statement:
            return True
        for key in ("AndStatement", "OrStatement"):
            if any(
                WAFv2._contains_xss_match(nested)
                for nested in (statement.get(key) or {}).get("Statements", [])
            ):
                return True
        return False

    @staticmethod
    def _rule_action_overrides(statement: dict) -> dict[str, str]:
        """Map each overridden rule of a rule group statement to the action it uses."""
        return {
            override["Name"]: next(iter(override.get("ActionToUse") or {}), "")
            for override in statement.get("RuleActionOverrides") or []
        }

    @staticmethod
    def _excluded_rules(statement: dict) -> list[str]:
        """Names of the rules a rule group statement switches to Count with ExcludedRules."""
        return [rule["Name"] for rule in statement.get("ExcludedRules") or []]

    @staticmethod
    def _build_rule(rule: dict, statement: dict) -> "Rule":
        """Build a Rule model from a WAFv2 rule and its statement.

        Args:
            rule: Rule dictionary from GetWebACL or GetRuleGroup.
            statement: Statement to inspect (FirewallManagerStatement for Firewall Manager groups).

        Returns:
            The parsed Rule.
        """
        managed_statement = statement.get("ManagedRuleGroupStatement")
        reference_statement = statement.get("RuleGroupReferenceStatement") or {}
        reference = None
        if reference_statement.get("ARN"):
            reference = RuleGroupReference(
                arn=reference_statement["ARN"],
                rule_action_overrides=WAFv2._rule_action_overrides(reference_statement),
                excluded_rules=WAFv2._excluded_rules(reference_statement),
            )
        return Rule(
            name=rule.get("Name", ""),
            cloudwatch_metrics_enabled=rule.get("VisibilityConfig", {}).get(
                "CloudWatchMetricsEnabled", False
            ),
            managed_rule_group=(
                ManagedRuleGroup(
                    vendor_name=managed_statement.get("VendorName", ""),
                    name=managed_statement.get("Name", ""),
                    version=managed_statement.get("Version", ""),
                    effective_version=managed_statement.get("Version") or None,
                    rule_action_overrides=WAFv2._rule_action_overrides(
                        managed_statement
                    ),
                    excluded_rules=WAFv2._excluded_rules(managed_statement),
                )
                if managed_statement
                else None
            ),
            overridden_to_count="Count" in (rule.get("OverrideAction") or {}),
            action=next(iter(rule.get("Action") or {}), ""),
            xss_match_statement=WAFv2._contains_xss_match(statement),
            rule_group_reference=reference,
        )

    def _get_rule_groups(self):
        """Read every referenced customer rule group once, however many Web ACLs reference it."""
        references = {}
        for acl in self.web_acls.values():
            for rule in acl.rule_groups:
                reference = rule.rule_group_reference
                if reference:
                    references.setdefault(reference.arn, (acl, []))[1].append(reference)
        self.__threading_call__(self._get_rule_group, list(references.values()))

    def _get_rule_group(self, group_references):
        """Read one customer rule group and share its rules with every reference to it.

        Args:
            group_references: A Web ACL referencing the rule group, and every
                RuleGroupReference that points to the same rule group ARN.
        """
        logger.info("WAFv2 - Getting Rule Group...")
        acl, references = group_references
        try:
            rule_group = self._get_client_for_web_acl(acl).get_rule_group(
                ARN=references[0].arn
            )
            rules = [
                self._build_rule(group_rule, group_rule.get("Statement", {}))
                for group_rule in rule_group["RuleGroup"].get("Rules", [])
            ]
            for reference in references:
                reference.rules = rules
                reference.rules_retrieved = True
        except Exception as error:
            logger.error(
                f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_default_managed_rule_group_versions(self):
        """Resolve the default version of every managed rule group used without a pinned version."""
        groups = {}
        for acl in self.web_acls.values():
            for rule in acl.rules + acl.rule_groups:
                managed = rule.managed_rule_group
                if managed and not managed.version:
                    key = (managed.vendor_name, managed.name, acl.scope, acl.region)
                    groups.setdefault(key, (acl, []))[1].append(managed)
        self.__threading_call__(
            self._get_default_managed_rule_group_version, list(groups.values())
        )

    def _get_default_managed_rule_group_version(self, group):
        """Read a managed rule group's current default version and record it on every use.

        Args:
            group: A Web ACL using the managed rule group, and every unpinned
                ManagedRuleGroup with the same vendor, name, scope and region.
        """
        logger.info("WAFv2 - Getting Managed Rule Group Default Version...")
        acl, managed_groups = group
        try:
            response = self._get_client_for_web_acl(
                acl
            ).list_available_managed_rule_group_versions(
                VendorName=managed_groups[0].vendor_name,
                Name=managed_groups[0].name,
                Scope=acl.scope.value,
                Limit=1,
            )
            # Unversioned rule groups have no CurrentDefaultVersion.
            default_version = response.get("CurrentDefaultVersion", "")
            for managed in managed_groups:
                managed.effective_version = default_version
        except Exception as error:
            logger.error(
                f"{acl.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_tags(self, resource: any):
        logger.info("WAFv2 - Listing tags...")
        try:
            resource.tags = (
                self._get_client_for_web_acl(resource)
                .list_tags_for_resource(ResourceARN=resource.arn)
                .get("TagInfoForResource", {})
                .get("TagList", [])
            )
        except Exception as error:
            logger.error(
                f"{resource.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class Scope(Enum):
    """Enumeration for the scope of the Web ACL."""

    REGIONAL = "REGIONAL"
    CLOUDFRONT = "CLOUDFRONT"


class ManagedRuleGroup(BaseModel):
    """Managed rule group referenced by a Web ACL rule."""

    vendor_name: str
    name: str
    version: str = ""
    # Rules of the group whose action is overridden, mapped to the action used
    # (Count, Block, Allow, Captcha or Challenge).
    rule_action_overrides: dict[str, str] = {}
    # Rules of the group switched to Count through the legacy ExcludedRules.
    excluded_rules: list[str] = []
    # The pinned version, or the vendor's current default when none is pinned
    # ("" for unversioned groups); None when the default could not be read.
    effective_version: Optional[str] = None


class RuleGroupReference(BaseModel):
    """Customer rule group referenced by a Web ACL rule, read with GetRuleGroup."""

    arn: str
    rule_action_overrides: dict[str, str] = {}
    excluded_rules: list[str] = []
    rules: list["Rule"] = []
    # False until GetRuleGroup succeeds: empty rules on an unread group are unknown.
    rules_retrieved: bool = False


class Rule(BaseModel):
    """Model representing a rule for the Web ACL."""

    name: str
    cloudwatch_metrics_enabled: bool = False
    managed_rule_group: Optional[ManagedRuleGroup] = None
    # True when OverrideAction is Count: the referenced rule group only counts
    # the requests it matches instead of applying its rule actions.
    overridden_to_count: bool = False
    # Action of a rule with its own statement (Block, Allow, Count, Captcha or Challenge).
    action: str = ""
    # True when the statement holds an XssMatchStatement, directly or inside
    # And/Or statements; one inside a NotStatement does not count.
    xss_match_statement: bool = False
    rule_group_reference: Optional[RuleGroupReference] = None


RuleGroupReference.update_forward_refs()


class WebAclv2(BaseModel):
    """Model representing a Web ACL for WAFv2."""

    arn: str
    name: str
    id: str
    albs: list[str]
    user_pools: list[str]
    region: str
    logging_enabled: bool = False
    tags: Optional[list]
    scope: Scope = Scope.REGIONAL
    rules: list[Rule] = []
    rule_groups: list[Rule] = []
    # False until GetWebACL is read and parsed: empty rules on an unread ACL are unknown.
    rules_retrieved: bool = False
