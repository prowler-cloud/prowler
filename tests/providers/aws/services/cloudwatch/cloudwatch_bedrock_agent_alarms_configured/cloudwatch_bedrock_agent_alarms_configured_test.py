from unittest import mock

from prowler.providers.aws.services.bedrock.bedrock_service import Agent
from prowler.providers.aws.services.cloudwatch.cloudwatch_service import (
    MetricAlarm,
    MetricReference,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_PATH = (
    "prowler.providers.aws.services.cloudwatch."
    "cloudwatch_bedrock_agent_alarms_configured."
    "cloudwatch_bedrock_agent_alarms_configured"
)


def _run_check(bedrock_client, cloudwatch_client):
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider(),
        ),
        mock.patch(f"{CHECK_PATH}.bedrock_agent_client", new=bedrock_client),
        mock.patch(f"{CHECK_PATH}.cloudwatch_client", new=cloudwatch_client),
    ):
        from prowler.providers.aws.services.cloudwatch.cloudwatch_bedrock_agent_alarms_configured.cloudwatch_bedrock_agent_alarms_configured import (
            cloudwatch_bedrock_agent_alarms_configured,
        )

        return cloudwatch_bedrock_agent_alarms_configured().execute()


def _agent(region=AWS_REGION_US_EAST_1):
    return Agent(
        id="agent-id",
        name="agent",
        arn=f"arn:aws:bedrock:{region}:{AWS_ACCOUNT_NUMBER}:agent/agent-id",
        region=region,
    )


def _bedrock_client(agents=None, scan_errors=None):
    client = mock.MagicMock()
    client.agents = {agent.arn: agent for agent in agents or []}
    client.agents_scan_errors = scan_errors or {}
    return client


def _cloudwatch_client(
    alarms=None,
    scanned_regions=(AWS_REGION_US_EAST_1,),
    scan_errors=None,
    metric_alarms="unset",
):
    client = mock.MagicMock()
    client.metric_alarms = (
        list(alarms or []) if metric_alarms == "unset" else metric_alarms
    )
    client.all_metric_alarms = list(alarms or [])
    client.metric_alarms_scanned_regions = set(scanned_regions)
    client.metric_alarms_scan_errors = scan_errors or {}
    client.audited_partition = "aws"
    client.audited_account = AWS_ACCOUNT_NUMBER
    return client


def _alarm(
    references,
    region=AWS_REGION_US_EAST_1,
    actions_enabled=True,
    name="agent-alarm",
):
    return MetricAlarm(
        arn=f"arn:aws:cloudwatch:{region}:{AWS_ACCOUNT_NUMBER}:alarm:{name}",
        name=name,
        region=region,
        alarm_actions=[],
        actions_enabled=actions_enabled,
        metric_references=references,
    )


def _agent_metric(
    name="InvocationCount",
    namespace="AWS/Bedrock/Agents",
    account_id=None,
):
    return MetricReference(
        namespace=namespace,
        name=name,
        dimensions={"Agent": "agent-id"},
        account_id=account_id,
    )


class Test_cloudwatch_bedrock_agent_alarms_configured:
    def test_direct_alarm_pass(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client([_alarm([_agent_metric()])]),
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_id == "bedrock-agent-rate-alarms"
        assert (
            result[0].resource_arn
            == f"arn:aws:cloudwatch:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:alarm:bedrock-agent-rate-alarms"
        )
        assert result[0].status_extended == (
            "CloudWatch has an enabled alarm for Bedrock Agent invocation or "
            f"throttling metrics in region {AWS_REGION_US_EAST_1}."
        )

    def test_throttling_metric_pass(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client([_alarm([_agent_metric("InvocationThrottles")])]),
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_disabled_alarm_fail(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client([_alarm([_agent_metric()], actions_enabled=False)]),
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "CloudWatch has no enabled alarms for Bedrock Agent invocation or "
            f"throttling metrics in region {AWS_REGION_US_EAST_1}."
        )

    def test_unrelated_namespace_fail(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client(
                [
                    _alarm(
                        [
                            _agent_metric(namespace="AWS/Lambda"),
                            _agent_metric(name="Invocations"),
                        ]
                    )
                ]
            ),
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_cross_account_reference_fail(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client([_alarm([_agent_metric(account_id="111122223333")])]),
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_no_agents_no_findings(self):
        result = _run_check(
            _bedrock_client([]),
            _cloudwatch_client([_alarm([_agent_metric()])]),
        )

        assert result == []

    def test_regions_are_checked_separately(self):
        result = _run_check(
            _bedrock_client([_agent(), _agent(region=AWS_REGION_EU_WEST_1)]),
            _cloudwatch_client(
                [_alarm([_agent_metric()], region=AWS_REGION_US_EAST_1)],
                scanned_regions=(AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1),
            ),
        )

        assert {finding.region: finding.status for finding in result} == {
            AWS_REGION_EU_WEST_1: "FAIL",
            AWS_REGION_US_EAST_1: "PASS",
        }

    def test_filtered_agent_uses_full_alarm_inventory(self):
        # metric_alarms is filtered, all_metric_alarms is not: a filtered-out
        # alarm that covers the region must still count.
        filtered_alarm = _alarm([_agent_metric()])
        client = _cloudwatch_client([filtered_alarm], metric_alarms=[])

        result = _run_check(_bedrock_client([_agent()]), client)

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_cloudwatch_error_is_manual(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client(
                scan_errors={AWS_REGION_US_EAST_1: "AccessDenied"},
                scanned_regions=(),
            ),
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert result[0].status_extended == (
            "Cannot evaluate Bedrock Agent alarm coverage in region "
            f"{AWS_REGION_US_EAST_1}: cloudwatch:DescribeAlarms returned "
            "AccessDenied. Check API access and retry the scan."
        )

    def test_bedrock_error_is_manual(self):
        result = _run_check(
            _bedrock_client(
                [], scan_errors={AWS_REGION_US_EAST_1: "AccessDeniedException"}
            ),
            _cloudwatch_client([]),
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert result[0].status_extended == (
            "Cannot evaluate Bedrock Agent alarm coverage in region "
            f"{AWS_REGION_US_EAST_1}: bedrock:ListAgents returned "
            "AccessDeniedException. Check API access and retry the scan."
        )

    def test_bedrock_error_overrides_covering_alarm(self):
        result = _run_check(
            _bedrock_client(
                [_agent()], scan_errors={AWS_REGION_US_EAST_1: "ThrottlingException"}
            ),
            _cloudwatch_client([_alarm([_agent_metric()])]),
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"

    def test_unscanned_cloudwatch_region_is_manual(self):
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client([], scanned_regions=()),
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert result[0].status_extended == (
            "Cannot evaluate Bedrock Agent alarm coverage in region "
            f"{AWS_REGION_US_EAST_1}: CloudWatch alarms were not scanned."
        )

    def test_unavailable_inventory_stays_regional(self):
        # metric_alarms is None (unknown inventory) but the region was listed:
        # the finding must still be emitted for that region.
        result = _run_check(
            _bedrock_client([_agent()]),
            _cloudwatch_client([], metric_alarms=None),
        )

        assert len(result) == 1
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].status == "FAIL"
