from unittest import mock

from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


class Test_teams_unmanaged_communication_disabled:
    def test_no_user_settings(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN
        teams_client.user_settings = None
        teams_client.external_access_policy = None

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_unmanaged_communication_allowed(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_service import UserSettings
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            teams_client.user_settings = UserSettings(
                allow_teams_consumer=True,
            )
            teams_client.external_access_policy = None

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "Teams users can communicate with unmanaged users."
            )
            assert result[0].resource == teams_client.user_settings.dict()
            assert result[0].resource_name == "Teams User Settings"
            assert result[0].resource_id == "userSettings"
            assert result[0].location == "global"

    def test_unmanaged_communication_restricted(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_service import UserSettings
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            teams_client.user_settings = UserSettings(
                allow_teams_consumer=False,
            )
            teams_client.external_access_policy = None

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "Teams users cannot communicate with unmanaged users."
            )
            assert result[0].resource == teams_client.user_settings.dict()
            assert result[0].resource_name == "Teams User Settings"
            assert result[0].resource_id == "userSettings"
            assert result[0].location == "global"

    def test_unmanaged_communication_restricted_by_global_policy(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_service import (
                ExternalAccessPolicy,
                UserSettings,
            )
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            teams_client.external_access_policy = ExternalAccessPolicy(
                enable_teams_consumer_access=False,
            )
            teams_client.user_settings = UserSettings(
                allow_teams_consumer=True,
            )

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "Teams users cannot communicate with unmanaged users."
            )
            assert result[0].resource == teams_client.external_access_policy.dict()
            assert result[0].resource_name == "Teams Global External Access Policy"
            assert result[0].resource_id == "teamsGlobalExternalAccessPolicy"
            assert result[0].location == "global"

    def test_unmanaged_communication_restricted_by_org_settings_with_global_policy_allowed(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_service import (
                ExternalAccessPolicy,
                UserSettings,
            )
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            teams_client.external_access_policy = ExternalAccessPolicy(
                enable_teams_consumer_access=True,
            )
            teams_client.user_settings = UserSettings(
                allow_teams_consumer=False,
            )

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "Teams users cannot communicate with unmanaged users."
            )
            assert result[0].resource == teams_client.external_access_policy.dict()
            assert result[0].resource_name == "Teams Global External Access Policy"
            assert result[0].resource_id == "teamsGlobalExternalAccessPolicy"

    def test_unmanaged_communication_allowed_by_both_global_policy_and_org_settings(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_service import (
                ExternalAccessPolicy,
                UserSettings,
            )
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            teams_client.external_access_policy = ExternalAccessPolicy(
                enable_teams_consumer_access=True,
            )
            teams_client.user_settings = UserSettings(
                allow_teams_consumer=True,
            )

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "Teams users can communicate with unmanaged users."
            )
            assert result[0].resource == teams_client.external_access_policy.dict()
            assert result[0].resource_name == "Teams Global External Access Policy"
            assert result[0].resource_id == "teamsGlobalExternalAccessPolicy"

    def test_unmanaged_communication_allowed_by_global_policy_only(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN
        teams_client.user_settings = None

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_service import (
                ExternalAccessPolicy,
            )
            from prowler.providers.m365.services.teams.teams_unmanaged_communication_disabled.teams_unmanaged_communication_disabled import (
                teams_unmanaged_communication_disabled,
            )

            teams_client.external_access_policy = ExternalAccessPolicy(
                enable_teams_consumer_access=True,
            )

            check = teams_unmanaged_communication_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert result[0].resource == teams_client.external_access_policy.dict()
