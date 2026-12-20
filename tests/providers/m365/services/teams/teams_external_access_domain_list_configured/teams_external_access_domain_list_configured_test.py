from unittest import mock

from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


class Test_teams_external_access_domain_list_configured:
    def test_no_user_settings(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN
        teams_client.user_settings = None

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured import (
                teams_external_access_domain_list_configured,
            )

            check = teams_external_access_domain_list_configured()
            result = check.execute()
            assert len(result) == 0

    def test_external_access_disabled_passes(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured import (
                teams_external_access_domain_list_configured,
            )
            from prowler.providers.m365.services.teams.teams_service import UserSettings

            teams_client.user_settings = UserSettings(
                allow_external_access=False,
            )

            check = teams_external_access_domain_list_configured()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "External access is disabled in Microsoft Teams."
            )

    def test_allowed_domains_list_passes(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured import (
                teams_external_access_domain_list_configured,
            )
            from prowler.providers.m365.services.teams.teams_service import UserSettings

            teams_client.user_settings = UserSettings(
                allow_external_access=True,
                allowed_domains=["partner.example"],
            )

            check = teams_external_access_domain_list_configured()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert "allowed domains list (1 domain(s))" in result[0].status_extended

    def test_blocked_domains_list_passes(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured import (
                teams_external_access_domain_list_configured,
            )
            from prowler.providers.m365.services.teams.teams_service import UserSettings

            teams_client.user_settings = UserSettings(
                allow_external_access=True,
                blocked_domains=["untrusted.example"],
            )

            check = teams_external_access_domain_list_configured()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert "blocked domains list (1 domain(s))" in result[0].status_extended

    def test_unrestricted_external_access_fails(self):
        teams_client = mock.MagicMock()
        teams_client.audited_tenant = "audited_tenant"
        teams_client.audited_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured.teams_client",
                new=teams_client,
            ),
        ):
            from prowler.providers.m365.services.teams.teams_external_access_domain_list_configured.teams_external_access_domain_list_configured import (
                teams_external_access_domain_list_configured,
            )
            from prowler.providers.m365.services.teams.teams_service import UserSettings

            teams_client.user_settings = UserSettings(
                allow_external_access=True,
                allowed_domains=[],
                blocked_domains=[],
            )

            check = teams_external_access_domain_list_configured()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "External access in Microsoft Teams is enabled for all external domains without an allowed or blocked domains list."
            )
