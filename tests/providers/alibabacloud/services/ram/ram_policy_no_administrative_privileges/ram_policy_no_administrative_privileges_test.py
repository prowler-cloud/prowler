from unittest import mock

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


class TestRamPolicyNoAdministrativePrivileges:
    def test_admin_policy(self):
        """An attached policy that allows everything fails."""
        ram_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ram.ram_policy_no_administrative_privileges.ram_policy_no_administrative_privileges.ram_client",
                new=ram_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ram.ram_policy_no_administrative_privileges.ram_policy_no_administrative_privileges import (
                ram_policy_no_administrative_privileges,
            )
            from prowler.providers.alibabacloud.services.ram.ram_service import Policy

            ram_client.region = "cn-hangzhou"
            ram_client.audited_account = "1234567890"
            ram_client.policies = {
                "policy": Policy(
                    name="policy",
                    policy_type="Custom",
                    attachment_count=1,
                    document={
                        "Statement": [
                            {"Effect": "Allow", "Action": "*", "Resource": "*"}
                        ]
                    },
                )
            }

            result = ram_policy_no_administrative_privileges().execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"

    def test_limited_policy(self):
        """An attached policy with limited actions passes."""
        ram_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ram.ram_policy_no_administrative_privileges.ram_policy_no_administrative_privileges.ram_client",
                new=ram_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ram.ram_policy_no_administrative_privileges.ram_policy_no_administrative_privileges import (
                ram_policy_no_administrative_privileges,
            )
            from prowler.providers.alibabacloud.services.ram.ram_service import Policy

            ram_client.region = "cn-hangzhou"
            ram_client.audited_account = "1234567890"
            ram_client.policies = {
                "policy": Policy(
                    name="policy",
                    policy_type="Custom",
                    attachment_count=1,
                    document={
                        "Statement": [
                            {"Effect": "Allow", "Action": "oss:Get*", "Resource": "*"}
                        ]
                    },
                )
            }

            result = ram_policy_no_administrative_privileges().execute()

            assert len(result) == 1
            assert result[0].status == "PASS"

    def test_unreadable_document(self):
        """A policy whose document cannot be read gets no finding."""
        ram_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ram.ram_policy_no_administrative_privileges.ram_policy_no_administrative_privileges.ram_client",
                new=ram_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ram.ram_policy_no_administrative_privileges.ram_policy_no_administrative_privileges import (
                ram_policy_no_administrative_privileges,
            )
            from prowler.providers.alibabacloud.services.ram.ram_service import Policy

            ram_client.region = "cn-hangzhou"
            ram_client.audited_account = "1234567890"
            ram_client.policies = {
                "policy": Policy(
                    name="policy",
                    policy_type="Custom",
                    attachment_count=1,
                    document=None,
                )
            }

            result = ram_policy_no_administrative_privileges().execute()

            assert len(result) == 0
