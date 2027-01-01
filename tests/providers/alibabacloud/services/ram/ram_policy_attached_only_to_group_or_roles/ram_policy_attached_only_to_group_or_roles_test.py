from unittest import mock

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


class TestRamPolicyAttachedOnlyToGroupOrRoles:
    def test_user_with_policy(self):
        """A user with a directly attached policy fails."""
        ram_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ram.ram_policy_attached_only_to_group_or_roles.ram_policy_attached_only_to_group_or_roles.ram_client",
                new=ram_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ram.ram_policy_attached_only_to_group_or_roles.ram_policy_attached_only_to_group_or_roles import (
                ram_policy_attached_only_to_group_or_roles,
            )
            from prowler.providers.alibabacloud.services.ram.ram_service import (
                AttachedPolicy,
                User,
            )

            ram_client.region = "cn-hangzhou"
            ram_client.audited_account = "1234567890"
            ram_client.users = [
                User(
                    name="user",
                    user_id="1",
                    attached_policies=[
                        AttachedPolicy(policy_name="policy", policy_type="Custom")
                    ],
                )
            ]

            result = ram_policy_attached_only_to_group_or_roles().execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"

    def test_user_without_policies(self):
        """A user without attached policies passes."""
        ram_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ram.ram_policy_attached_only_to_group_or_roles.ram_policy_attached_only_to_group_or_roles.ram_client",
                new=ram_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ram.ram_policy_attached_only_to_group_or_roles.ram_policy_attached_only_to_group_or_roles import (
                ram_policy_attached_only_to_group_or_roles,
            )
            from prowler.providers.alibabacloud.services.ram.ram_service import (
                User,
            )

            ram_client.region = "cn-hangzhou"
            ram_client.audited_account = "1234567890"
            ram_client.users = [User(name="user", user_id="1", attached_policies=[])]

            result = ram_policy_attached_only_to_group_or_roles().execute()

            assert len(result) == 1
            assert result[0].status == "PASS"

    def test_user_unreadable_policies(self):
        """A user whose policies cannot be listed gets no finding."""
        ram_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ram.ram_policy_attached_only_to_group_or_roles.ram_policy_attached_only_to_group_or_roles.ram_client",
                new=ram_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ram.ram_policy_attached_only_to_group_or_roles.ram_policy_attached_only_to_group_or_roles import (
                ram_policy_attached_only_to_group_or_roles,
            )
            from prowler.providers.alibabacloud.services.ram.ram_service import (
                User,
            )

            ram_client.region = "cn-hangzhou"
            ram_client.audited_account = "1234567890"
            ram_client.users = [User(name="user", user_id="1", attached_policies=None)]

            result = ram_policy_attached_only_to_group_or_roles().execute()

            assert len(result) == 0
