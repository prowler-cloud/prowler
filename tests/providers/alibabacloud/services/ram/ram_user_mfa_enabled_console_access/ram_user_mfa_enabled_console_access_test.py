from unittest import mock

import pytest

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


def run_check(**user):
    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=set_mocked_alibabacloud_provider(),
    ):
        from prowler.providers.alibabacloud.services.ram.ram_service import User

        ram_client = mock.MagicMock()
        ram_client.audited_account = "1234567890"
        ram_client.region = "cn-hangzhou"
        ram_client.users = [User(name="user1", user_id="user1", **user)] if user else []

        with mock.patch(
            "prowler.providers.alibabacloud.services.ram.ram_user_mfa_enabled_console_access.ram_user_mfa_enabled_console_access.ram_client",
            new=ram_client,
        ):
            from prowler.providers.alibabacloud.services.ram.ram_user_mfa_enabled_console_access.ram_user_mfa_enabled_console_access import (
                ram_user_mfa_enabled_console_access,
            )

            return ram_user_mfa_enabled_console_access().execute()


class Test_ram_user_mfa_enabled_console_access:
    def test_no_resources(self):
        assert run_check() == []

    @pytest.mark.parametrize(
        "mfa_bind_required, status", [(True, "PASS"), (False, "FAIL")]
    )
    def test_console_user(self, mfa_bind_required, status):
        result = run_check(has_console_access=True, mfa_bind_required=mfa_bind_required)

        assert [finding.status for finding in result] == [status]
        assert result[0].resource_id == "user1"

    @pytest.mark.parametrize("has_console_access", [False, None])
    def test_no_known_console_access_is_not_a_finding(self, has_console_access):
        assert run_check(has_console_access=has_console_access) == []
