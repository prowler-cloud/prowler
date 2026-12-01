import datetime
from unittest import mock

import pytest
import pytz
from boto3 import client
from moto import mock_aws

from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

AWS_ACCOUNT_NUMBER = "123456789012"
AWS_REGION = "us-east-1"


@pytest.fixture
def unused_key_context():
    """Provide a real IAM report and check with an isolated assessment clock."""
    with mock_aws():
        iam_api = client("iam")
        user = "test-user"
        arn = iam_api.create_user(UserName=user)["User"]["Arn"]
        iam_api.tag_user(UserName=user, Tags=[{"Key": "Name", "Value": user}])
        from prowler.providers.aws.services.iam.iam_service import IAM

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config={"max_unused_access_keys_days": 45}
        )
        service_client = IAM(aws_provider)
        credential = service_client.credential_report[0]
        credential["user_creation_time"] = "2025-01-01T00:00:00Z"

        # Restore singleton imports created by this fixture.
        with (
            mock.patch.dict("sys.modules"),
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.iam_client",
                new=service_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.datetime"
            ) as clock,
        ):
            from prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused import (
                iam_user_accesskey_unused,
            )

            now = datetime.datetime(2026, 12, 1, 12, tzinfo=pytz.utc)
            clock.datetime.now.return_value = now
            yield iam_user_accesskey_unused(), service_client, credential, arn, now


class Test_iam_user_accesskey_unused_test:
    @pytest.mark.parametrize("key_number", [1, 2])
    @pytest.mark.parametrize(
        "key_age, last_use_age, maximum_days, active, expected_status",
        [
            pytest.param(100, None, 45, True, "FAIL", id="old-no-recorded-use"),
            pytest.param(10, None, 45, True, "PASS", id="new-no-recorded-use"),
            pytest.param(45, None, 45, True, "PASS", id="exact-whole-day-limit"),
            pytest.param(46, None, 45, True, "FAIL", id="over-whole-day-limit"),
            pytest.param(20, None, 15, True, "FAIL", id="custom-short-window"),
            pytest.param(20, None, 30, True, "PASS", id="custom-long-window"),
            pytest.param(110, 100, 45, False, "PASS", id="inactive-old-key"),
            pytest.param(100, 10, 45, True, "PASS", id="recorded-recent-use"),
            pytest.param(110, 100, 45, True, "FAIL", id="recorded-old-use"),
        ],
    )
    def test_access_key_unused_window(
        self,
        key_number,
        key_age,
        last_use_age,
        maximum_days,
        active,
        expected_status,
        unused_key_context,
    ):
        """Only active keys beyond their applicable unused window fail."""
        check, service_client, credential, arn, now = unused_key_context
        service_client.audit_config["max_unused_access_keys_days"] = maximum_days
        credential[f"access_key_{key_number}_active"] = "true" if active else "false"
        credential[f"access_key_{key_number}_last_rotated"] = (
            (now - datetime.timedelta(days=key_age)).isoformat() if active else "N/A"
        )
        credential[f"access_key_{key_number}_last_used_date"] = (
            "N/A"
            if last_use_age is None
            else (now - datetime.timedelta(days=last_use_age)).isoformat()
        )

        result = check.execute()
        assert len(result) == 1
        assert result[0].status == expected_status
        assert result[0].resource_id == (
            f"test-user/AccessKey{key_number}"
            if expected_status == "FAIL"
            else "test-user"
        )
        assert result[0].resource_arn == arn
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_tags == [{"Key": "Name", "Value": "test-user"}]
        if expected_status == "FAIL":
            if last_use_age is None:
                assert result[0].status_extended == (
                    f"User test-user access key {key_number} has no recorded use and was created or last rotated {key_age} days ago, exceeding {maximum_days} days."
                )
            else:
                assert result[0].status_extended == (
                    f"User test-user has not used access key {key_number} in the last {maximum_days} days ({last_use_age} days)."
                )
        elif active:
            assert result[0].status_extended == (
                f"User test-user does not have unused access keys for {maximum_days} days."
            )
        else:
            assert (
                result[0].status_extended == "User test-user does not have access keys."
            )

    @pytest.mark.parametrize(
        "no_use_slots, expected_ids",
        [
            ([1], ["test-user/AccessKey1"]),
            ([2], ["test-user/AccessKey2"]),
            ([1, 2], ["test-user/AccessKey1", "test-user/AccessKey2"]),
        ],
    )
    def test_keys_without_recorded_use_are_reported_independently(
        self, no_use_slots, expected_ids, unused_key_context
    ):
        """A recent second key cannot mask a stale key without recorded use."""
        check, _, credential, arn, now = unused_key_context
        for key_number in (1, 2):
            credential[f"access_key_{key_number}_active"] = "true"
            credential[f"access_key_{key_number}_last_rotated"] = (
                now - datetime.timedelta(days=100)
            ).isoformat()
            credential[f"access_key_{key_number}_last_used_date"] = (
                "N/A"
                if key_number in no_use_slots
                else (now - datetime.timedelta(days=10)).isoformat()
            )

        result = check.execute()
        assert [report.resource_id for report in result] == expected_ids
        for report in result:
            assert report.status == "FAIL"
            assert report.resource_arn == arn
            assert report.region == AWS_REGION_US_EAST_1
            assert report.resource_tags == [{"Key": "Name", "Value": "test-user"}]

    @mock_aws
    def test_user_no_access_keys(self):
        iam_client = client("iam")
        user = "test-user"
        arn = iam_client.create_user(UserName=user)["User"]["Arn"]

        iam_client.tag_user(UserName=user, Tags=[{"Key": "Name", "Value": "test-user"}])

        from prowler.providers.aws.services.iam.iam_service import IAM

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config={"max_unused_access_keys_days": 45}
        )

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.iam_client",
                new=IAM(aws_provider),
            ) as service_client:
                from prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused import (
                    iam_user_accesskey_unused,
                )

                service_client.credential_report[0][
                    "access_key_1_last_rotated"
                ] == "N/A"
                service_client.credential_report[0][
                    "access_key_2_last_rotated"
                ] == "N/A"

                check = iam_user_accesskey_unused()
                result = check.execute()
                assert len(result) == 1
                assert result[0].status == "PASS"
                assert (
                    result[0].status_extended
                    == f"User {user} does not have access keys."
                )
                assert result[0].resource_id == user
                assert result[0].resource_arn == arn
                assert result[0].region == AWS_REGION_US_EAST_1
                assert result[0].resource_tags == [
                    {"Key": "Name", "Value": "test-user"}
                ]

    @mock_aws
    def test_user_access_key_1_not_used(self):
        credentials_last_rotated = (
            datetime.datetime.now(pytz.utc) - datetime.timedelta(days=100)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        iam_client = client("iam")
        user = "test-user"
        arn = iam_client.create_user(UserName=user)["User"]["Arn"]

        iam_client.tag_user(UserName=user, Tags=[{"Key": "Name", "Value": "test-user"}])

        from prowler.providers.aws.services.iam.iam_service import IAM

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config={"max_unused_access_keys_days": 45}
        )

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.iam_client",
                new=IAM(aws_provider),
            ) as service_client:
                from prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused import (
                    iam_user_accesskey_unused,
                )

                service_client.credential_report[0]["access_key_1_active"] = "true"
                service_client.credential_report[0][
                    "access_key_1_last_used_date"
                ] = credentials_last_rotated

                check = iam_user_accesskey_unused()
                result = check.execute()
                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert (
                    result[0].status_extended
                    == f"User {user} has not used access key 1 in the last 45 days (100 days)."
                )
                assert result[0].resource_id == user + "/AccessKey1"
                assert result[0].resource_arn == arn
                assert result[0].region == AWS_REGION_US_EAST_1
                assert result[0].resource_tags == [
                    {"Key": "Name", "Value": "test-user"}
                ]

    @mock_aws
    def test_user_access_key_2_not_used(self):
        credentials_last_rotated = (
            datetime.datetime.now(pytz.utc) - datetime.timedelta(days=100)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        iam_client = client("iam")
        user = "test-user"
        arn = iam_client.create_user(UserName=user)["User"]["Arn"]

        iam_client.tag_user(UserName=user, Tags=[{"Key": "Name", "Value": "test-user"}])

        from prowler.providers.aws.services.iam.iam_service import IAM

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config={"max_unused_access_keys_days": 45}
        )

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.iam_client",
                new=IAM(aws_provider),
            ) as service_client:
                from prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused import (
                    iam_user_accesskey_unused,
                )

                service_client.credential_report[0]["access_key_2_active"] = "true"
                service_client.credential_report[0][
                    "access_key_2_last_used_date"
                ] = credentials_last_rotated

                check = iam_user_accesskey_unused()
                result = check.execute()
                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert (
                    result[0].status_extended
                    == f"User {user} has not used access key 2 in the last 45 days (100 days)."
                )
                assert result[0].resource_id == user + "/AccessKey2"
                assert result[0].resource_arn == arn
                assert result[0].region == AWS_REGION_US_EAST_1
                assert result[0].resource_tags == [
                    {"Key": "Name", "Value": "test-user"}
                ]

    @mock_aws
    def test_user_both_access_keys_not_used(self):
        credentials_last_rotated = (
            datetime.datetime.now(pytz.utc) - datetime.timedelta(days=100)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        iam_client = client("iam")
        user = "test-user"
        arn = iam_client.create_user(UserName=user)["User"]["Arn"]

        iam_client.tag_user(UserName=user, Tags=[{"Key": "Name", "Value": "test-user"}])

        from prowler.providers.aws.services.iam.iam_service import IAM

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config={"max_unused_access_keys_days": 45}
        )

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.iam_client",
                new=IAM(aws_provider),
            ) as service_client:
                from prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused import (
                    iam_user_accesskey_unused,
                )

                service_client.credential_report[0]["access_key_1_active"] = "true"
                service_client.credential_report[0][
                    "access_key_1_last_used_date"
                ] = credentials_last_rotated

                service_client.credential_report[0]["access_key_2_active"] = "true"
                service_client.credential_report[0][
                    "access_key_2_last_used_date"
                ] = credentials_last_rotated

                check = iam_user_accesskey_unused()
                result = check.execute()
                assert len(result) == 2
                assert result[0].status == "FAIL"
                assert (
                    result[0].status_extended
                    == f"User {user} has not used access key 1 in the last 45 days (100 days)."
                )
                assert result[0].resource_id == user + "/AccessKey1"
                assert result[0].resource_arn == arn
                assert result[0].region == AWS_REGION_US_EAST_1
                assert result[0].resource_tags == [
                    {"Key": "Name", "Value": "test-user"}
                ]

                assert result[1].status == "FAIL"
                assert (
                    result[1].status_extended
                    == f"User {user} has not used access key 2 in the last 45 days (100 days)."
                )
                assert result[1].resource_id == user + "/AccessKey2"
                assert result[1].resource_arn == arn
                assert result[1].region == AWS_REGION

    @mock_aws
    def test_user_both_access_keys_used(self):
        credentials_last_rotated = (
            datetime.datetime.now(pytz.utc) - datetime.timedelta(days=10)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        iam_client = client("iam")
        user = "test-user"
        arn = iam_client.create_user(UserName=user)["User"]["Arn"]

        iam_client.tag_user(UserName=user, Tags=[{"Key": "Name", "Value": "test-user"}])

        from prowler.providers.aws.services.iam.iam_service import IAM

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], audit_config={"max_unused_access_keys_days": 45}
        )

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused.iam_client",
                new=IAM(aws_provider),
            ) as service_client:
                from prowler.providers.aws.services.iam.iam_user_accesskey_unused.iam_user_accesskey_unused import (
                    iam_user_accesskey_unused,
                )

                service_client.credential_report[0]["access_key_1_active"] = "true"
                service_client.credential_report[0][
                    "access_key_1_last_used_date"
                ] = credentials_last_rotated

                service_client.credential_report[0]["access_key_2_active"] = "true"
                service_client.credential_report[0][
                    "access_key_2_last_used_date"
                ] = credentials_last_rotated

                check = iam_user_accesskey_unused()
                result = check.execute()
                assert len(result) == 1
                assert result[0].status == "PASS"
                assert (
                    result[0].status_extended
                    == f"User {user} does not have unused access keys for 45 days."
                )
                assert result[0].resource_id == user
                assert result[0].resource_arn == arn
                assert result[0].region == AWS_REGION_US_EAST_1
                assert result[0].resource_tags == [
                    {"Key": "Name", "Value": "test-user"}
                ]
