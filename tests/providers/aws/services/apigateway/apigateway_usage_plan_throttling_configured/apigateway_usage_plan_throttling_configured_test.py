from unittest import mock

from boto3 import client
from moto import mock_aws

from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_MODULE = "prowler.providers.aws.services.apigateway.apigateway_usage_plan_throttling_configured.apigateway_usage_plan_throttling_configured"


def create_rest_api_stage(apigateway_client, stage_name="prod"):
    rest_api = apigateway_client.create_rest_api(name="test-rest-api")
    root_resource_id = apigateway_client.get_resources(restApiId=rest_api["id"])[
        "items"
    ][0]["id"]
    apigateway_client.put_method(
        restApiId=rest_api["id"],
        resourceId=root_resource_id,
        httpMethod="GET",
        authorizationType="NONE",
    )
    apigateway_client.put_integration(
        restApiId=rest_api["id"],
        resourceId=root_resource_id,
        httpMethod="GET",
        type="MOCK",
    )
    apigateway_client.create_deployment(restApiId=rest_api["id"], stageName=stage_name)
    return rest_api["id"]


def run_check():
    from prowler.providers.aws.services.apigateway.apigateway_service import (
        APIGateway,
    )

    aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.apigateway_client", new=APIGateway(aws_provider)),
    ):
        from prowler.providers.aws.services.apigateway.apigateway_usage_plan_throttling_configured.apigateway_usage_plan_throttling_configured import (
            apigateway_usage_plan_throttling_configured,
        )

        return apigateway_usage_plan_throttling_configured().execute()


class Test_apigateway_usage_plan_throttling_configured:
    @mock_aws
    def test_no_usage_plans(self):
        assert run_check() == []

    @mock_aws
    def test_usage_plan_with_throttling(self):
        apigateway_client = client("apigateway", region_name=AWS_REGION_US_EAST_1)
        api_id = create_rest_api_stage(apigateway_client)
        usage_plan = apigateway_client.create_usage_plan(
            name="throttled-plan",
            apiStages=[{"apiId": api_id, "stage": "prod"}],
            throttle={"rateLimit": 100.0, "burstLimit": 200},
            tags={"team": "payments"},
        )

        result = run_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"API Gateway usage plan throttled-plan throttles API stages {api_id}/prod at 100 requests per second with a burst of 200."
        )
        assert result[0].resource_id == usage_plan["id"]
        assert (
            result[0].resource_arn
            == f"arn:aws:apigateway:{AWS_REGION_US_EAST_1}::/usageplans/{usage_plan['id']}"
        )
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_tags == [{"team": "payments"}]

    @mock_aws
    def test_usage_plan_without_throttling(self):
        apigateway_client = client("apigateway", region_name=AWS_REGION_US_EAST_1)
        api_id = create_rest_api_stage(apigateway_client)
        usage_plan = apigateway_client.create_usage_plan(
            name="open-plan",
            apiStages=[{"apiId": api_id, "stage": "prod"}],
        )

        result = run_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"API Gateway usage plan open-plan does not set both a throttle rate and burst limit for API stages {api_id}/prod."
        )
        assert result[0].resource_id == usage_plan["id"]
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_tags == [{}]

    @mock_aws
    def test_usage_plan_with_zero_burst_limit(self):
        apigateway_client = client("apigateway", region_name=AWS_REGION_US_EAST_1)
        api_id = create_rest_api_stage(apigateway_client)
        apigateway_client.create_usage_plan(
            name="no-burst-plan",
            apiStages=[{"apiId": api_id, "stage": "prod"}],
            throttle={"rateLimit": 50.0, "burstLimit": 0},
        )

        result = run_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"

    @mock_aws
    def test_usage_plan_without_api_stages_is_not_reported(self):
        apigateway_client = client("apigateway", region_name=AWS_REGION_US_EAST_1)
        apigateway_client.create_usage_plan(name="unattached-plan")

        assert run_check() == []
