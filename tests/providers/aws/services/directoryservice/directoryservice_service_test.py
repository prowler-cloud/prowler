from datetime import datetime
from unittest.mock import patch

import botocore
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

from prowler.providers.aws.services.directoryservice.directoryservice_service import (
    AuthenticationProtocol,
    CertificateState,
    CertificateType,
    DirectoryService,
    DirectoryType,
    EventTopicStatus,
    RadiusStatus,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    mocked_api_response,
    set_mocked_aws_provider,
)

# Mocking Access Analyzer Calls
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    """We have to mock every AWS API call using Boto3"""
    if operation_name == "DescribeDirectories":
        return {
            "DirectoryDescriptions": [
                {
                    "DirectoryId": "d-12345a1b2",
                    "Name": "test-directory",
                    "Type": "MicrosoftAD",
                    "ShortName": "test-directory",
                    "RadiusSettings": {
                        "RadiusServers": [
                            "test-server",
                        ],
                        "RadiusPort": 9999,
                        "RadiusTimeout": 100,
                        "RadiusRetries": 100,
                        "SharedSecret": "test-shared-secret",
                        "AuthenticationProtocol": "MS-CHAPv2",
                        "DisplayLabel": "test-directory",
                        "UseSameUsername": True | False,
                    },
                    "RadiusStatus": "Creating",
                },
            ],
        }
    if operation_name == "ListLogSubscriptions":
        return {
            "LogSubscriptions": [
                {
                    "DirectoryId": "d-12345a1b2",
                    "LogGroupName": "test-log-group",
                    "SubscriptionCreatedDateTime": datetime(2022, 1, 1),
                },
            ],
        }
    if operation_name == "DescribeEventTopics":
        return {
            "EventTopics": [
                {
                    "DirectoryId": "d-12345a1b2",
                    "TopicName": "test-topic",
                    "TopicArn": f"arn:aws:sns:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:test-topic",
                    "CreatedDateTime": datetime(2022, 1, 1),
                    "Status": "Registered",
                },
            ]
        }

    if operation_name == "ListCertificates":
        return {
            "CertificatesInfo": [
                {
                    "CertificateId": "test-certificate",
                    "CommonName": "test-certificate",
                    "State": "Registered",
                    "ExpiryDateTime": datetime(2023, 1, 1),
                    "Type": "ClientLDAPS",
                },
            ]
        }
    if operation_name == "GetSnapshotLimits":
        return {
            "SnapshotLimits": {
                "ManualSnapshotsLimit": 123,
                "ManualSnapshotsCurrentCount": 123,
                "ManualSnapshotsLimitReached": True,
            }
        }
    if operation_name == "ListTagsForResource":
        return {
            "Tags": [
                {"Key": "string", "Value": "string"},
            ],
        }
    return make_api_call(self, operation_name, kwarg)


# Mock generate_regional_clients()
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
class Test_DirectoryService_Service:
    # Test DirectoryService Client
    @mock_aws
    def test_get_client(self):
        directoryservice = DirectoryService(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert (
            directoryservice.regional_clients[AWS_REGION_EU_WEST_1].__class__.__name__
            == "DirectoryService"
        )

    # Test DirectoryService Session
    @mock_aws
    def test__get_session__(self):
        directoryservice = DirectoryService(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert directoryservice.session.__class__.__name__ == "Session"

    # Test DirectoryService Service
    @mock_aws
    def test__get_service__(self):
        directoryservice = DirectoryService(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )
        assert directoryservice.service == "ds"

    @mock_aws
    def test_describe_directories(self):
        # Set partition for the service
        directoryservice = DirectoryService(
            set_mocked_aws_provider([AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1])
        )

        # _describe_directories
        assert directoryservice.directories["d-12345a1b2"].id == "d-12345a1b2"
        assert (
            directoryservice.directories["d-12345a1b2"].arn
            == f"arn:aws:ds:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:directory/d-12345a1b2"
        )
        assert (
            directoryservice.directories["d-12345a1b2"].type
            == DirectoryType.MicrosoftAD
        )
        assert directoryservice.directories["d-12345a1b2"].name == "test-directory"
        assert (
            directoryservice.directories["d-12345a1b2"].region == AWS_REGION_EU_WEST_1
        )
        assert directoryservice.directories["d-12345a1b2"].tags == [
            {"Key": "string", "Value": "string"},
        ]
        assert (
            directoryservice.directories[
                "d-12345a1b2"
            ].radius_settings.authentication_protocol
            == AuthenticationProtocol.MS_CHAPv2
        )
        assert (
            directoryservice.directories["d-12345a1b2"].radius_settings.status
            == RadiusStatus.Creating
        )

        # _list_log_subscriptions
        assert len(directoryservice.directories["d-12345a1b2"].log_subscriptions) == 1
        assert (
            directoryservice.directories["d-12345a1b2"]
            .log_subscriptions[0]
            .log_group_name
            == "test-log-group"
        )
        assert directoryservice.directories["d-12345a1b2"].log_subscriptions[
            0
        ].created_date_time == datetime(2022, 1, 1)

        # _describe_event_topics
        assert len(directoryservice.directories["d-12345a1b2"].event_topics) == 1
        assert (
            directoryservice.directories["d-12345a1b2"].event_topics[0].topic_name
            == "test-topic"
        )
        assert (
            directoryservice.directories["d-12345a1b2"].event_topics[0].topic_arn
            == f"arn:aws:sns:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:test-topic"
        )
        assert (
            directoryservice.directories["d-12345a1b2"].event_topics[0].status
            == EventTopicStatus.Registered
        )
        assert directoryservice.directories["d-12345a1b2"].event_topics[
            0
        ].created_date_time == datetime(2022, 1, 1)

        # _list_certificates
        assert len(directoryservice.directories["d-12345a1b2"].certificates) == 1
        assert (
            directoryservice.directories["d-12345a1b2"].certificates[0].id
            == "test-certificate"
        )
        assert (
            directoryservice.directories["d-12345a1b2"].certificates[0].common_name
            == "test-certificate"
        )
        assert (
            directoryservice.directories["d-12345a1b2"].certificates[0].state
            == CertificateState.Registered
        )
        assert directoryservice.directories["d-12345a1b2"].certificates[
            0
        ].expiry_date_time == datetime(2023, 1, 1)
        assert (
            directoryservice.directories["d-12345a1b2"].certificates[0].type
            == CertificateType.ClientLDAPS
        )

        # _get_snapshot_limits
        assert directoryservice.directories["d-12345a1b2"].snapshots_limits
        assert (
            directoryservice.directories[
                "d-12345a1b2"
            ].snapshots_limits.manual_snapshots_limit
            == 123
        )
        assert (
            directoryservice.directories[
                "d-12345a1b2"
            ].snapshots_limits.manual_snapshots_current_count
            == 123
        )
        assert (
            directoryservice.directories[
                "d-12345a1b2"
            ].snapshots_limits.manual_snapshots_limit_reached
            is True
        )

    @pytest.mark.parametrize("failed_index", [0, 1, 2])
    @pytest.mark.parametrize(
        "error_code", ["EntityDoesNotExistException", "ClientException"]
    )
    @mock_aws
    def test_list_log_subscriptions_continues_after_directory_error(
        self, failed_index, error_code
    ):
        directory_ids = ["d-0000000000", "d-0000000001", "d-0000000002"]

        def mock_api_call_with_directory_error(client, operation_name, parameters):
            if operation_name == "DescribeDirectories":
                return mocked_api_response(
                    "ds",
                    operation_name,
                    {
                        "DirectoryDescriptions": [
                            {
                                "DirectoryId": directory_id,
                                "Name": directory_id,
                                "Type": "MicrosoftAD",
                            }
                            for directory_id in directory_ids
                        ]
                    },
                )
            if operation_name == "ListLogSubscriptions":
                directory_id = parameters["DirectoryId"]
                if directory_id == directory_ids[failed_index]:
                    raise ClientError(
                        {
                            "Error": {
                                "Code": error_code,
                                "Message": "The directory is unavailable",
                            }
                        },
                        operation_name,
                    )
                page = "second" if parameters.get("NextToken") else "first"
                response = {
                    "LogSubscriptions": [
                        {
                            "DirectoryId": directory_id,
                            "LogGroupName": f"{directory_id}-{page}",
                            "SubscriptionCreatedDateTime": datetime(2022, 1, 1),
                        }
                    ]
                }
                if page == "first":
                    response["NextToken"] = "next-page"
                return mocked_api_response("ds", operation_name, response)
            return mock_make_api_call(client, operation_name, parameters)

        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_api_call_with_directory_error,
        ):
            directoryservice = DirectoryService(
                set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
            )

        assert set(directoryservice.directories) == set(directory_ids)
        assert (
            directoryservice.directories[directory_ids[failed_index]].log_subscriptions
            == []
        )
        for index, directory_id in enumerate(directory_ids):
            if index == failed_index:
                continue
            assert [
                subscription.log_group_name
                for subscription in directoryservice.directories[
                    directory_id
                ].log_subscriptions
            ] == [f"{directory_id}-first", f"{directory_id}-second"]
            assert all(
                subscription.created_date_time == datetime(2022, 1, 1)
                for subscription in directoryservice.directories[
                    directory_id
                ].log_subscriptions
            )

    @pytest.mark.parametrize("failed_index", [0, 1, 2])
    @pytest.mark.parametrize(
        "failed_operation,error_code",
        [
            ("ListTagsForResource", "EntityDoesNotExistException"),
            ("ListTagsForResource", "ClientException"),
            ("ListTagsForResource", "EndpointConnectionError"),
            ("ListCertificates", "EndpointConnectionError"),
            ("ListCertificates", "ClientException"),
            ("ListCertificates", "UnsupportedOperationException"),
        ],
    )
    @mock_aws
    def test_resource_collection_continues_after_directory_error(
        self, failed_index, failed_operation, error_code
    ):
        directory_ids = ["d-0000000000", "d-0000000001", "d-0000000002"]

        def mock_api_call_with_directory_error(client, operation_name, parameters):
            if operation_name == "DescribeDirectories":
                return mocked_api_response(
                    "ds",
                    operation_name,
                    {
                        "DirectoryDescriptions": [
                            {
                                "DirectoryId": directory_id,
                                "Name": directory_id,
                                "Type": "MicrosoftAD",
                            }
                            for directory_id in directory_ids
                        ]
                    },
                )
            if operation_name == failed_operation:
                directory_id = parameters.get("ResourceId") or parameters["DirectoryId"]
                if directory_id == directory_ids[failed_index]:
                    if error_code == "EndpointConnectionError":
                        raise EndpointConnectionError(
                            endpoint_url=client.meta.endpoint_url
                        )
                    raise ClientError(
                        {
                            "Error": {
                                "Code": error_code,
                                "Message": "The directory is unavailable",
                            }
                        },
                        operation_name,
                    )
                if operation_name == "ListTagsForResource":
                    response = {"Tags": [{"Key": "directory", "Value": directory_id}]}
                else:
                    response = {
                        "CertificatesInfo": [
                            {
                                "CertificateId": f"{directory_id}-certificate",
                                "CommonName": f"{directory_id}.example.com",
                                "State": "Registered",
                                "ExpiryDateTime": datetime(2027, 1, 1),
                                "Type": "ClientLDAPS",
                            }
                        ]
                    }
                return mocked_api_response("ds", operation_name, response)
            return mock_make_api_call(client, operation_name, parameters)

        with (
            patch(
                "botocore.client.BaseClient._make_api_call",
                new=mock_api_call_with_directory_error,
            ),
            patch(
                "prowler.providers.aws.services.directoryservice.directoryservice_service.logger"
            ) as logger,
        ):
            directoryservice = DirectoryService(
                set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
            )

        assert set(directoryservice.directories) == set(directory_ids)
        for index, directory_id in enumerate(directory_ids):
            if index == failed_index:
                continue
            directory = directoryservice.directories[directory_id]
            if failed_operation == "ListTagsForResource":
                assert directory.tags == [{"Key": "directory", "Value": directory_id}]
            else:
                assert len(directory.certificates) == 1
                certificate = directory.certificates[0]
                assert certificate.id == f"{directory_id}-certificate"
                assert certificate.common_name == f"{directory_id}.example.com"
                assert certificate.state == CertificateState.Registered
                assert certificate.type == CertificateType.ClientLDAPS
                assert certificate.expiry_date_time == datetime(2027, 1, 1)

        log = (
            logger.warning
            if error_code == "UnsupportedOperationException"
            else logger.error
        )
        log.assert_called_once()
        assert AWS_REGION_EU_WEST_1 in log.call_args.args[0]
        assert error_code in log.call_args.args[0]
