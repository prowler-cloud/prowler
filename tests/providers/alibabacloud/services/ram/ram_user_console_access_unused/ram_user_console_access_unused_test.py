from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

import pytest
from alibabacloud_ram20150501 import models as sdk_models

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


def run_check(last_login_date):
    """Run the check on a console user as the RAM API describes it."""
    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=set_mocked_alibabacloud_provider(),
    ):
        from prowler.providers.alibabacloud.services.ram.ram_service import RAM, User

        ram_client = RAM.__new__(RAM)
        ram_client.audit_config = {}
        ram_client.audited_account = "1234567890"
        ram_client.region = "cn-hangzhou"
        ram_client.users = [User(name="user1", user_id="u1")]
        ram_client.client = mock.MagicMock()
        ram_client.client.get_login_profile.return_value = SimpleNamespace(
            body=sdk_models.GetLoginProfileResponseBody(
                login_profile=sdk_models.GetLoginProfileResponseBodyLoginProfile(
                    user_name="user1", mfabind_required=True
                )
            )
        )
        if isinstance(last_login_date, Exception):
            ram_client.client.get_user.side_effect = last_login_date
        else:
            ram_client.client.get_user.return_value = SimpleNamespace(
                body=sdk_models.GetUserResponseBody(
                    user=sdk_models.GetUserResponseBodyUser(
                        user_name="user1", last_login_date=last_login_date
                    )
                )
            )
        ram_client._get_user_login_profile()

        with mock.patch(
            "prowler.providers.alibabacloud.services.ram.ram_user_console_access_unused.ram_user_console_access_unused.ram_client",
            new=ram_client,
        ):
            from prowler.providers.alibabacloud.services.ram.ram_user_console_access_unused.ram_user_console_access_unused import (
                ram_user_console_access_unused,
            )

            return ram_client, ram_user_console_access_unused().execute()


def days_ago(days):
    login = datetime.now(timezone.utc) - timedelta(days=days)
    return login.strftime("%Y-%m-%dT%H:%M:%SZ")


class Test_ram_user_console_access_unused:
    def test_recent_login_passes(self):
        _, result = run_check(days_ago(10))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "has logged in to the console" in result[0].status_extended

    def test_old_login_fails(self):
        _, result = run_check(days_ago(200))

        assert result[0].status == "FAIL"
        assert "has not logged in to the console" in result[0].status_extended

    @pytest.mark.parametrize("last_login_date", [None, ""])
    def test_never_logged_in_fails(self, last_login_date):
        _, result = run_check(last_login_date)

        assert result[0].status == "FAIL"
        assert "never logged in" in result[0].status_extended

    def test_failed_user_read_keeps_the_console_access(self):
        ram_client, _ = run_check(Exception("NoPermission"))

        assert ram_client.users[0].has_console_access is True
        assert ram_client.users[0].mfa_bind_required is True
