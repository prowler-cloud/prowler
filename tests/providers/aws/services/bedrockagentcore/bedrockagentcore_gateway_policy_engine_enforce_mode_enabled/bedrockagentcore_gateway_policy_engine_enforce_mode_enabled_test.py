from unittest import mock

from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_service import (
    AgentCoreGateway,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

GATEWAY_ID = "gw-12345"
GATEWAY_NAME = "test-gateway"
GATEWAY_ARN = (
    f"arn:aws:bedrock-agentcore:{AWS_REGION_US_EAST_1}:"
    f"{AWS_ACCOUNT_NUMBER}:gateway/{GATEWAY_ID}"
)
POLICY_ENGINE_ARN = (
    f"arn:aws:bedrock-agentcore:{AWS_REGION_US_EAST_1}:"
    f"{AWS_ACCOUNT_NUMBER}:policy-engine/pe-12345"
)
CHECK_MODULE = (
    "prowler.providers.aws.services.bedrockagentcore."
    "bedrockagentcore_gateway_policy_engine_enforce_mode_enabled."
    "bedrockagentcore_gateway_policy_engine_enforce_mode_enabled"
)


def _gateway(
    policy_engine_arn=POLICY_ENGINE_ARN,
    policy_engine_mode="ENFORCE",
    detail_retrieved=True,
):
    return AgentCoreGateway(
        id=GATEWAY_ID,
        name=GATEWAY_NAME,
        arn=GATEWAY_ARN,
        region=AWS_REGION_US_EAST_1,
        policy_engine_arn=policy_engine_arn,
        policy_engine_mode=policy_engine_mode,
        detail_retrieved=detail_retrieved,
    )


def _run(gateways=(), scan_errors=None):
    client = mock.MagicMock()
    client.gateways = {gateway.arn: gateway for gateway in gateways}
    client.gateways_scan_errors = scan_errors or {}
    client.audited_partition = "aws"
    client.audited_account = AWS_ACCOUNT_NUMBER
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_US_EAST_1]),
        ),
        mock.patch(f"{CHECK_MODULE}.bedrockagentcore_client", new=client),
    ):
        from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_gateway_policy_engine_enforce_mode_enabled.bedrockagentcore_gateway_policy_engine_enforce_mode_enabled import (
            bedrockagentcore_gateway_policy_engine_enforce_mode_enabled,
        )

        return bedrockagentcore_gateway_policy_engine_enforce_mode_enabled().execute()


class Test_bedrockagentcore_gateway_policy_engine_enforce_mode_enabled:
    def test_no_gateways(self):
        assert _run() == []

    def test_gateway_with_enforced_policy_engine_passes(self):
        result = _run([_gateway()])
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore gateway {GATEWAY_NAME} has Policy Engine {POLICY_ENGINE_ARN} attached in ENFORCE mode in region {AWS_REGION_US_EAST_1}."
        )
        assert result[0].resource_id == GATEWAY_ID
        assert result[0].resource_arn == GATEWAY_ARN
        assert result[0].region == AWS_REGION_US_EAST_1

    def test_gateway_without_policy_engine_fails(self):
        result = _run([_gateway(policy_engine_arn=None, policy_engine_mode=None)])
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore gateway {GATEWAY_NAME} does not have a Policy Engine attached in region {AWS_REGION_US_EAST_1}."
        )

    def test_gateway_with_log_only_policy_engine_fails(self):
        result = _run([_gateway(policy_engine_mode="LOG_ONLY")])
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore gateway {GATEWAY_NAME} has Policy Engine mode set to LOG_ONLY instead of ENFORCE in region {AWS_REGION_US_EAST_1}."
        )

    def test_gateway_with_unretrieved_details_is_manual(self):
        result = _run(
            [
                _gateway(
                    policy_engine_arn=None,
                    policy_engine_mode=None,
                    detail_retrieved=False,
                )
            ]
        )
        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "could not be retrieved" in result[0].status_extended

    def test_gateway_with_arn_but_missing_mode_is_manual(self):
        result = _run([_gateway(policy_engine_mode=None)])
        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "mode could not be determined" in result[0].status_extended

    def test_gateway_list_scan_error_reports_manual(self):
        result = _run(
            [_gateway()],
            scan_errors={AWS_REGION_EU_WEST_1: "AccessDeniedException"},
        )
        assert [f.status for f in result] == ["MANUAL", "PASS"]
        assert result[0].region == AWS_REGION_EU_WEST_1
        assert "AccessDeniedException" in result[0].status_extended
        assert result[1].region == AWS_REGION_US_EAST_1
