from datetime import datetime
from unittest import mock

import pytest
from moto import mock_aws

from prowler.providers.aws.services.directoryservice.directoryservice_service import (
    Directory,
    DirectoryType,
    LogSubscriptions,
)
from tests.providers.aws.utils import set_mocked_aws_provider

AWS_REGION = "eu-west-1"
AWS_ACCOUNT_NUMBER = "123456789012"


class Test_directoryservice_directory_log_forwarding_enabled:
    @pytest.mark.parametrize("include_known_directories", [False, True])
    @pytest.mark.usefixtures("isolated_directoryservice_imports")
    @mock_aws
    def test_unknown_logging_is_not_reported(self, include_known_directories):
        directories = {}
        for index in range(3 if include_known_directories else 1):
            directory_id = f"d-000000000{index}"
            directory = Directory(
                name=f"directory-{index}",
                id=directory_id,
                arn=f"arn:aws:ds:{AWS_REGION}:{AWS_ACCOUNT_NUMBER}:directory/{directory_id}",
                type=DirectoryType.MicrosoftAD,
                region=AWS_REGION,
            )
            if index == 1:
                directory.log_subscriptions = []
            elif index == 2:
                directory.log_subscriptions = [
                    LogSubscriptions(
                        log_group_name="test-log-group",
                        created_date_time=datetime(2022, 1, 1),
                    )
                ]
            directories[directory_id] = directory

        directoryservice_client = mock.MagicMock()
        directoryservice_client.directories = directories
        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider([AWS_REGION]),
            ),
            mock.patch(
                "prowler.providers.aws.services.directoryservice.directoryservice_service.DirectoryService",
                return_value=directoryservice_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.directoryservice.directoryservice_directory_log_forwarding_enabled.directoryservice_directory_log_forwarding_enabled.directoryservice_client",
                new=directoryservice_client,
            ),
        ):
            from prowler.providers.aws.services.directoryservice.directoryservice_directory_log_forwarding_enabled.directoryservice_directory_log_forwarding_enabled import (
                directoryservice_directory_log_forwarding_enabled,
            )

            result = directoryservice_directory_log_forwarding_enabled().execute()

        assert [finding.resource_id for finding in result] == (
            ["d-0000000001", "d-0000000002"] if include_known_directories else []
        )
        for finding, status, setting in zip(
            result, ["FAIL", "PASS"], ["disabled", "enabled"]
        ):
            assert finding.status == status
            assert finding.region == AWS_REGION
            assert finding.resource_tags == []
            assert finding.resource_arn == directories[finding.resource_id].arn
            assert finding.status_extended == (
                f"Directory Service {finding.resource_id} have log forwarding "
                f"to CloudWatch {setting}."
            )

    def test_no_directories(self):
        directoryservice_client = mock.MagicMock
        directoryservice_client.directories = {}
        with mock.patch(
            "prowler.providers.aws.services.directoryservice.directoryservice_service.DirectoryService",
            new=directoryservice_client,
        ):
            # Test Check
            from prowler.providers.aws.services.directoryservice.directoryservice_directory_log_forwarding_enabled.directoryservice_directory_log_forwarding_enabled import (
                directoryservice_directory_log_forwarding_enabled,
            )

            check = directoryservice_directory_log_forwarding_enabled()
            result = check.execute()

            assert len(result) == 0

    def test_one_directory_logging_disabled(self):
        directoryservice_client = mock.MagicMock
        directory_name = "test-directory"
        directory_id = "d-12345a1b2"
        directory_arn = (
            f"arn:aws:ds:{AWS_REGION}:{AWS_ACCOUNT_NUMBER}:directory/d-12345a1b2"
        )
        directoryservice_client.directories = {
            directory_name: Directory(
                name=directory_name,
                arn=directory_arn,
                id=directory_id,
                type=DirectoryType.MicrosoftAD,
                region=AWS_REGION,
                log_subscriptions=[],
            )
        }
        with mock.patch(
            "prowler.providers.aws.services.directoryservice.directoryservice_service.DirectoryService",
            new=directoryservice_client,
        ):
            # Test Check
            from prowler.providers.aws.services.directoryservice.directoryservice_directory_log_forwarding_enabled.directoryservice_directory_log_forwarding_enabled import (
                directoryservice_directory_log_forwarding_enabled,
            )

            check = directoryservice_directory_log_forwarding_enabled()
            result = check.execute()

            assert len(result) == 1
            assert result[0].resource_id == directory_id
            assert result[0].resource_arn == directory_arn
            assert result[0].resource_tags == []
            assert result[0].region == AWS_REGION
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Directory Service {directory_id} have log forwarding to CloudWatch disabled."
            )

    def test_one_directory_logging_enabled(self):
        directoryservice_client = mock.MagicMock
        directory_name = "test-directory"
        directory_id = "d-12345a1b2"
        directory_arn = (
            f"arn:aws:ds:{AWS_REGION}:{AWS_ACCOUNT_NUMBER}:directory/d-12345a1b2"
        )
        directoryservice_client.directories = {
            directory_name: Directory(
                name=directory_name,
                arn=directory_arn,
                id=directory_id,
                type=DirectoryType.MicrosoftAD,
                region=AWS_REGION,
                log_subscriptions=[
                    LogSubscriptions(
                        log_group_name="test-log-group",
                        created_date_time=datetime(2022, 1, 1),
                    )
                ],
            )
        }

        with mock.patch(
            "prowler.providers.aws.services.directoryservice.directoryservice_service.DirectoryService",
            new=directoryservice_client,
        ):
            # Test Check
            from prowler.providers.aws.services.directoryservice.directoryservice_directory_log_forwarding_enabled.directoryservice_directory_log_forwarding_enabled import (
                directoryservice_directory_log_forwarding_enabled,
            )

            check = directoryservice_directory_log_forwarding_enabled()
            result = check.execute()

            assert len(result) == 1
            assert result[0].resource_id == directory_id
            assert result[0].resource_arn == directory_arn
            assert result[0].resource_tags == []
            assert result[0].region == AWS_REGION
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Directory Service {directory_id} have log forwarding to CloudWatch enabled."
            )
