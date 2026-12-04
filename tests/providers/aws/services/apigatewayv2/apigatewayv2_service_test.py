import botocore
import pytest
from boto3 import client
from mock import patch
from moto import mock_aws

from prowler.providers.aws.services.apigatewayv2.apigatewayv2_service import (
    ApiGatewayV2,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    mocked_api_response,
    set_mocked_aws_provider,
)

# Mocking ApiGatewayV2 Calls
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    """
    We have to mock every AWS API call using Boto3

    Rationale -> https://github.com/boto/botocore/blob/develop/botocore/client.py#L810:L816
    """
    if operation_name == "GetAuthorizers":
        return {"Items": [{"AuthorizerId": "authorizer-id", "Name": "test-authorizer"}]}
    elif operation_name == "GetStages":
        if kwarg["ApiId"] == "not-found-api":
            raise botocore.exceptions.ClientError(
                {
                    "Error": {
                        "Code": "NotFoundException",
                        "Message": "API not found",
                    }
                },
                "GetStages",
            )
        return {
            "Items": [
                {
                    "AccessLogSettings": {
                        "DestinationArn": "string",
                        "Format": "string",
                    },
                    "StageName": "test-stage",
                }
            ]
        }
    return make_api_call(self, operation_name, kwarg)


@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
class Test_ApiGatewayV2_Service:
    # Test ApiGatewayV2 Service
    @mock_aws
    def test_service(self):
        # ApiGatewayV2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        assert apigatewayv2.service == "apigatewayv2"

    # Test ApiGatewayV2 Client
    @mock_aws
    def test_client(self):
        # ApiGatewayV2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        for regional_client in apigatewayv2.regional_clients.values():
            assert regional_client.__class__.__name__ == "ApiGatewayV2"

    # Test ApiGatewayV2 Session
    @mock_aws
    def test__get_session__(self):
        # ApiGatewayV2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        assert apigatewayv2.session.__class__.__name__ == "Session"

    # Test ApiGatewayV2 Session
    @mock_aws
    def test_audited_account(self):
        # ApiGatewayV2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        assert apigatewayv2.audited_account == AWS_ACCOUNT_NUMBER

    # Test ApiGatewayV2 Get APIs
    @mock_aws
    def test_get_apis(self):
        # Generate ApiGatewayV2 Client
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        # Create ApiGatewayV2 API
        apigatewayv2_client.create_api(
            Name="test-api", ProtocolType="HTTP", Tags={"test": "test"}
        )
        # ApiGatewayV2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        assert len(apigatewayv2.apis) == len(apigatewayv2_client.get_apis()["Items"])
        assert apigatewayv2.apis[0].tags == [{"test": "test"}]

    # Test ApiGatewayV2 Get Authorizers
    @mock_aws
    def test_get_authorizers(self):
        # Generate ApiGatewayV2 Client
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        # Create ApiGatewayV2 Rest API
        api = apigatewayv2_client.create_api(Name="test-api", ProtocolType="HTTP")
        # Create authorizer
        apigatewayv2_client.create_authorizer(
            ApiId=api["ApiId"],
            AuthorizerType="REQUEST",
            IdentitySource=[],
            Name="auth1",
            AuthorizerPayloadFormatVersion="2.0",
        )
        # ApiGatewayV2 client for this test class
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        assert apigatewayv2.apis[0].authorizer is True

    # Test ApiGatewayV2 Get Stages
    @mock_aws
    def test_get_stages(self):
        # Generate ApiGatewayV2 Client
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        # Create ApiGatewayV2 Rest API and a deployment stage
        apigatewayv2_client.create_api(Name="test-api", ProtocolType="HTTP")

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)
        assert apigatewayv2.apis[0].stages[0].logging is True

    @pytest.mark.parametrize("first_page_items", ["nonempty", "empty", "absent"])
    @mock_aws
    def test_get_stages_pagination(self, first_page_items):
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        api = apigatewayv2_client.create_api(Name="test-api", ProtocolType="HTTP")
        stage_requests = []

        def paginated_stages(regional_client, operation_name, api_params):
            if operation_name == "GetStages":
                stage_requests.append(api_params.copy())
                if "NextToken" not in api_params:
                    response = {
                        "Items": [
                            {
                                "StageName": "production",
                                "AccessLogSettings": {
                                    "DestinationArn": f"arn:aws:logs:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:log-group:api-logs",
                                    "Format": "$context.requestId",
                                },
                                "Tags": {"Environment": "production"},
                            }
                        ],
                        "NextToken": "next-stage-page",
                    }
                    if first_page_items == "empty":
                        response["Items"] = []
                    elif first_page_items == "absent":
                        response.pop("Items")
                else:
                    assert api_params["NextToken"] == "next-stage-page"
                    response = {
                        "Items": [
                            {
                                "StageName": "canary",
                                "Tags": {"Environment": "canary"},
                            }
                        ]
                    }
                return mocked_api_response("apigatewayv2", operation_name, response)
            return mock_make_api_call(regional_client, operation_name, api_params)

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=paginated_stages):
            apigatewayv2 = ApiGatewayV2(aws_provider)

        expected_stages = [
            ("production", True, [{"Environment": "production"}]),
            ("canary", False, [{"Environment": "canary"}]),
        ]
        if first_page_items != "nonempty":
            expected_stages = expected_stages[1:]
        assert [
            (stage.name, stage.logging, stage.tags)
            for stage in apigatewayv2.apis[0].stages
        ] == expected_stages
        assert stage_requests == [
            {"ApiId": api["ApiId"]},
            {"ApiId": api["ApiId"], "NextToken": "next-stage-page"},
        ]

        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            patch(
                "prowler.providers.aws.services.apigatewayv2.apigatewayv2_api_access_logging_enabled.apigatewayv2_api_access_logging_enabled.apigatewayv2_client",
                new=apigatewayv2,
            ),
        ):
            from prowler.providers.aws.services.apigatewayv2.apigatewayv2_api_access_logging_enabled.apigatewayv2_api_access_logging_enabled import (
                apigatewayv2_api_access_logging_enabled,
            )

            findings = apigatewayv2_api_access_logging_enabled().execute()

        expected_findings = [
            ("test-api-production", "PASS"),
            ("test-api-canary", "FAIL"),
        ]
        if first_page_items != "nonempty":
            expected_findings = expected_findings[1:]
        assert [
            (finding.resource_id, finding.status) for finding in findings
        ] == expected_findings
        assert findings[-1].status_extended == (
            f"API Gateway V2 test-api ID {api['ApiId']} in stage canary has access logging disabled."
        )
        assert findings[-1].resource_arn == apigatewayv2.apis[0].arn
        assert findings[-1].region == AWS_REGION_US_EAST_1

    @mock_aws
    def test_get_stages_pagination_for_each_api(self):
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        api_ids = [
            apigatewayv2_client.create_api(Name=name, ProtocolType="HTTP")["ApiId"]
            for name in ["first-api", "second-api"]
        ]
        stage_requests = {api_id: [] for api_id in api_ids}

        def paginated_stages(regional_client, operation_name, api_params):
            if operation_name == "GetStages":
                api_id = api_params["ApiId"]
                stage_requests[api_id].append(api_params.copy())
                if "NextToken" not in api_params:
                    response = {
                        "Items": [{"StageName": "first"}],
                        "NextToken": f"next-page-{api_id}",
                    }
                else:
                    assert api_params["NextToken"] == f"next-page-{api_id}"
                    response = {"Items": [{"StageName": "second"}]}
                return mocked_api_response("apigatewayv2", operation_name, response)
            return mock_make_api_call(regional_client, operation_name, api_params)

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=paginated_stages):
            apigatewayv2 = ApiGatewayV2(aws_provider)

        assert {
            api.id: [stage.name for stage in api.stages] for api in apigatewayv2.apis
        } == {api_id: ["first", "second"] for api_id in api_ids}
        for api_id in api_ids:
            assert stage_requests[api_id] == [
                {"ApiId": api_id},
                {"ApiId": api_id, "NextToken": f"next-page-{api_id}"},
            ]

    @pytest.mark.parametrize(
        "error_code,log_method",
        [
            ("TooManyRequestsException", "error"),
            ("NotFoundException", "warning"),
            ("RuntimeError", "error"),
        ],
    )
    @mock_aws
    def test_get_stages_later_page_error_keeps_collected_stages(
        self, error_code, log_method
    ):
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        failed_api_id, healthy_api_id = [
            apigatewayv2_client.create_api(Name=name, ProtocolType="HTTP")["ApiId"]
            for name in ["failed-api", "healthy-api"]
        ]
        stage_requests = []

        def failing_later_page(regional_client, operation_name, api_params):
            if operation_name == "GetStages":
                stage_requests.append(api_params.copy())
                if api_params["ApiId"] == healthy_api_id:
                    return mocked_api_response(
                        "apigatewayv2",
                        operation_name,
                        {"Items": [{"StageName": "healthy"}]},
                    )
                if "NextToken" not in api_params:
                    return mocked_api_response(
                        "apigatewayv2",
                        operation_name,
                        {
                            "Items": [{"StageName": "production"}],
                            "NextToken": "next-page",
                        },
                    )
                if error_code == "RuntimeError":
                    raise RuntimeError("Stage page unavailable")
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": error_code,
                            "Message": "Stage page unavailable",
                        }
                    },
                    operation_name,
                )
            return mock_make_api_call(regional_client, operation_name, api_params)

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        with (
            patch("botocore.client.BaseClient._make_api_call", new=failing_later_page),
            patch(
                "prowler.providers.aws.services.apigatewayv2.apigatewayv2_service.logger"
            ) as mock_logger,
        ):
            apigatewayv2 = ApiGatewayV2(aws_provider)

        assert {
            api.id: [stage.name for stage in api.stages] for api in apigatewayv2.apis
        } == {failed_api_id: ["production"], healthy_api_id: ["healthy"]}
        assert stage_requests == [
            {"ApiId": failed_api_id},
            {"ApiId": failed_api_id, "NextToken": "next-page"},
            {"ApiId": healthy_api_id},
        ]
        log = getattr(mock_logger, log_method)
        log.assert_called_once()
        assert error_code in log.call_args[0][0]
        getattr(
            mock_logger, "warning" if log_method == "error" else "error"
        ).assert_not_called()

    # Test ApiGatewayV2 Get Stages with NotFoundException
    @mock_aws
    @patch("prowler.providers.aws.services.apigatewayv2.apigatewayv2_service.logger")
    def test_get_stages_not_found_exception(self, mock_logger):
        # Generate ApiGatewayV2 Client
        apigatewayv2_client = client("apigatewayv2", region_name=AWS_REGION_US_EAST_1)
        # Create ApiGatewayV2 Rest API
        apigatewayv2_client.create_api(Name="test-api", ProtocolType="HTTP")

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        apigatewayv2 = ApiGatewayV2(aws_provider)

        # Force API ID to trigger NotFoundException
        apigatewayv2.apis[0].id = "not-found-api"

        # Call _get_stages to trigger the exception
        apigatewayv2._get_stages()

        mock_logger.warning.assert_called_once()
        assert "NotFoundException" in mock_logger.warning.call_args[0][0]
