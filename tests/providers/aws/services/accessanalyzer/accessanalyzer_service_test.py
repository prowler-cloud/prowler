from unittest.mock import patch

import botocore

from prowler.providers.aws.services.accessanalyzer.accessanalyzer_service import (
    AccessAnalyzer,
)
from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

# Mocking Access Analyzer Calls
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    """
    Mock every AWS API call using Boto3

    As you can see the operation_name has the list_analyzers snake_case form but
    we are using the ListAnalyzers form.
    Rationale -> https://github.com/boto/botocore/blob/develop/botocore/client.py#L810:L816
    """
    if operation_name == "ListAnalyzers":
        return {
            "analyzers": [
                {
                    "arn": "ARN",
                    "name": "Test Analyzer",
                    "status": "ACTIVE",
                    "findings": 0,
                    "tags": {"test": "test"},
                    "type": "ACCOUNT",
                    "region": "eu-west-1",
                }
            ]
        }
    if operation_name == "ListFindings":
        # If we only want to count the number of findings
        # we return a list of values just to count them
        return {
            "findings": [
                {
                    "id": "test_id1",
                }
            ]
        }
    if operation_name == "GetFinding":
        # If we only want to count the number of findings
        # we return a list of values just to count them
        return {"finding": {"id": "test_id1", "status": "ARCHIVED"}}
    return make_api_call(self, operation_name, kwarg)


def mock_generate_regional_clients(provider, service):
    regional_client = provider._session.current_session.client(
        service, region_name=AWS_REGION_EU_WEST_1
    )
    regional_client.region = AWS_REGION_EU_WEST_1
    return {AWS_REGION_EU_WEST_1: regional_client}


# Patch every AWS call using Boto3 and generate_regional_clients to have 1 client
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
class Test_AccessAnalyzer_Service:
    # Test AccessAnalyzer Client
    def test_get_client(self):
        access_analyzer = AccessAnalyzer(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert (
            access_analyzer.regional_clients[AWS_REGION_EU_WEST_1].__class__.__name__
            == "AccessAnalyzer"
        )

    # Test AccessAnalyzer Session
    def test__get_session__(self):
        access_analyzer = AccessAnalyzer(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert access_analyzer.session.__class__.__name__ == "Session"

    # Test AccessAnalyzer Service
    def test__get_service__(self):
        access_analyzer = AccessAnalyzer(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert access_analyzer.service == "accessanalyzer"

    def test_list_analyzers(self):
        access_analyzer = AccessAnalyzer(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert len(access_analyzer.analyzers) == 1
        assert access_analyzer.analyzers[0].arn == "ARN"
        assert access_analyzer.analyzers[0].name == "Test Analyzer"
        assert access_analyzer.analyzers[0].status == "ACTIVE"
        assert access_analyzer.analyzers[0].tags == [{"test": "test"}]
        assert access_analyzer.analyzers[0].type == "ACCOUNT"
        assert access_analyzer.analyzers[0].region == AWS_REGION_EU_WEST_1

    def test_list_findings(self):
        access_analyzer = AccessAnalyzer(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert len(access_analyzer.analyzers) == 1
        assert len(access_analyzer.analyzers[0].findings) == 1
        assert access_analyzer.analyzers[0].findings[0].status == "ARCHIVED"
        assert access_analyzer.analyzers[0].findings[0].id == "test_id1"

    def test_findings_access_denied(self):
        for denied_operation in ("ListFindings", "GetFinding"):

            def mock_access_denied(self, operation_name, kwarg):
                if operation_name == denied_operation:
                    raise botocore.exceptions.ClientError(
                        {
                            "Error": {
                                "Code": "AccessDeniedException",
                                "Message": "Denied",
                            }
                        },
                        operation_name,
                    )
                return mock_make_api_call(self, operation_name, kwarg)

            with patch(
                "botocore.client.BaseClient._make_api_call", new=mock_access_denied
            ):
                access_analyzer = AccessAnalyzer(
                    set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
                )
            assert len(access_analyzer.analyzers) == 1
            findings = access_analyzer.analyzers[0].findings
            if denied_operation == "ListFindings":
                assert findings == []
                assert access_analyzer.analyzers[0].findings_retrieved is False
            else:
                assert access_analyzer.analyzers[0].findings_retrieved is True
                assert len(findings) == 1
                assert findings[0].status is None

    def test_list_findings_error_on_second_page(self):
        def mock_second_page_error(self, operation_name, kwarg):
            if operation_name == "ListFindings":
                if "nextToken" in kwarg:
                    raise botocore.exceptions.ClientError(
                        {"Error": {"Code": "ThrottlingException", "Message": "Rate"}},
                        operation_name,
                    )
                return {"findings": [{"id": "test_id1"}], "nextToken": "page-2"}
            if operation_name == "GetFinding":
                return {"finding": {"id": "test_id1", "status": "ACTIVE"}}
            return mock_make_api_call(self, operation_name, kwarg)

        with patch(
            "botocore.client.BaseClient._make_api_call", new=mock_second_page_error
        ):
            access_analyzer = AccessAnalyzer(
                set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
            )
        analyzer = access_analyzer.analyzers[0]
        assert analyzer.findings_retrieved is False
        assert len(analyzer.findings) == 1
        assert analyzer.findings[0].status == "ACTIVE"
