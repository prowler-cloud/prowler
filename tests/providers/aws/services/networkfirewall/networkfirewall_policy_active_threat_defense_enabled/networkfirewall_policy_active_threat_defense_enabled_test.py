from unittest import mock

import pytest
from botocore.exceptions import ClientError

from prowler.providers.aws.services.networkfirewall.networkfirewall_service import (
    Firewall,
    NetworkFirewall,
)
from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

FIREWALL_ARN = "arn:aws:network-firewall:us-east-1:123456789012:firewall/my-firewall"
POLICY_ARN = "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/my-policy"
MANAGED_PREFIX = "arn:aws:network-firewall:us-east-1:aws-managed:stateful-rulegroup/"
STRICT_RULE = MANAGED_PREFIX + "AttackInfrastructureStrictOrder"
ACTION_RULE = MANAGED_PREFIX + "AttackInfrastructureActionOrder"


@pytest.fixture
def firewall():
    return Firewall(
        arn=FIREWALL_ARN,
        name="my-firewall",
        region=AWS_REGION_US_EAST_1,
        policy_arn=POLICY_ARN,
        tags=[{"Key": "Environment", "Value": "test"}],
    )


@pytest.fixture
def run_check():
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

    def execute(firewalls):
        client = mock.MagicMock()
        client.network_firewalls = {firewall.arn: firewall for firewall in firewalls}
        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.networkfirewall.networkfirewall_policy_active_threat_defense_enabled.networkfirewall_policy_active_threat_defense_enabled.networkfirewall_client",
                new=client,
            ),
        ):
            from prowler.providers.aws.services.networkfirewall.networkfirewall_policy_active_threat_defense_enabled.networkfirewall_policy_active_threat_defense_enabled import (
                networkfirewall_policy_active_threat_defense_enabled,
            )

            return networkfirewall_policy_active_threat_defense_enabled().execute()

    return execute


class Test_networkfirewall_policy_active_threat_defense_enabled:
    def test_no_firewalls(self, run_check):
        assert run_check([]) == []

    @pytest.mark.parametrize("rule_arn", [STRICT_RULE, ACTION_RULE])
    def test_managed_group_blocking(self, firewall, run_check, rule_arn):
        firewall.policy_retrieved = True
        firewall.stateful_rule_groups = [rule_arn]

        result = run_check([firewall])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "Network Firewall my-firewall policy has the AWS managed Active "
            "Threat Defense rule group in blocking mode."
        )
        assert result[0].resource_id == "my-firewall"
        assert result[0].resource_arn == FIREWALL_ARN
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_tags == firewall.tags

    @pytest.mark.parametrize(
        "rule_groups",
        [
            [],
            [MANAGED_PREFIX + "ThreatSignaturesStrictOrder"],
            [
                "arn:aws:network-firewall:us-east-1:123456789012:"
                "stateful-rulegroup/AttackInfrastructureStrictOrder"
            ],
            [STRICT_RULE + "-custom"],
        ],
    )
    def test_missing_managed_group(self, firewall, run_check, rule_groups):
        firewall.policy_retrieved = True
        firewall.stateful_rule_groups = rule_groups

        result = run_check([firewall])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Network Firewall my-firewall policy does not have the AWS "
            "managed Active Threat Defense rule group in blocking mode."
        )
        assert result[0].resource_arn == FIREWALL_ARN

    def test_alert_only(self, firewall, run_check):
        firewall.policy_retrieved = True
        firewall.stateful_rule_groups = [STRICT_RULE]
        firewall.stateful_rule_groups_alert_only = [STRICT_RULE]

        result = run_check([firewall])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Network Firewall my-firewall policy does not have the AWS "
            "managed Active Threat Defense rule group in blocking mode."
        )

    def test_unreadable_policy(self, firewall, run_check):
        assert run_check([firewall]) == []

    def test_next_generation_policy(self, firewall, run_check):
        firewall.policy_arn = POLICY_ARN.replace(
            "firewall-policy/", "firewall-policy-v2/"
        )
        firewall.policy_retrieved = True
        assert run_check([firewall]) == []

    def test_multiple_firewalls(self, firewall, run_check):
        firewall.policy_retrieved = True
        firewall.stateful_rule_groups = [STRICT_RULE]
        other = firewall.copy(
            update={
                "arn": FIREWALL_ARN + "-other",
                "name": "other",
                "stateful_rule_groups": [],
            }
        )

        result = run_check([firewall, other])

        assert len(result) == 2
        assert {finding.resource_id: finding.status for finding in result} == {
            "my-firewall": "PASS",
            "other": "FAIL",
        }

    def test_policy_collection_records_alert_override(self, firewall, run_check):
        service = mock.MagicMock()
        service.regional_clients[
            firewall.region
        ].describe_firewall_policy.return_value = {
            "FirewallPolicy": {
                "StatefulRuleGroupReferences": [
                    {
                        "ResourceArn": STRICT_RULE,
                        "Override": {"Action": "DROP_TO_ALERT"},
                    }
                ]
            }
        }

        NetworkFirewall._describe_firewall_policy(service, firewall)

        assert firewall.policy_retrieved is True
        assert firewall.stateful_rule_groups == [STRICT_RULE]
        assert firewall.stateful_rule_groups_alert_only == [STRICT_RULE]
        assert run_check([firewall])[0].status == "FAIL"

    def test_policy_collection_access_denied(self, firewall, run_check):
        service = mock.MagicMock()
        service.regional_clients[
            firewall.region
        ].describe_firewall_policy.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "DescribeFirewallPolicy"
        )

        NetworkFirewall._describe_firewall_policy(service, firewall)

        assert firewall.policy_retrieved is False
        assert run_check([firewall]) == []
