from unittest import mock
from unittest.mock import patch

from prowler.providers.m365.models import M365IdentityInfo
from prowler.providers.m365.services.teams.teams_service import (
    CloudStorageSettings,
    ExternalAccessPolicy,
    GlobalMeetingPolicy,
    GlobalMessagingPolicy,
    Teams,
    TeamsSettings,
    UserSettings,
)
from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


def mock_get_teams_client_configuration(_):
    return TeamsSettings(
        cloud_storage_settings=CloudStorageSettings(
            allow_box=False,
            allow_drop_box=False,
            allow_egnyte=False,
            allow_google_drive=False,
            allow_share_file=False,
        )
    )


def mock_get_global_meeting_policy(_):
    return GlobalMeetingPolicy(
        allow_anonymous_users_to_join_meeting=False,
        allow_anonymous_users_to_start_meeting=False,
        allow_external_participant_give_request_control=False,
        allow_external_non_trusted_meeting_chat=False,
        allow_cloud_recording=False,
        designated_presenter_role_mode="EveryoneUserOverride",
        allow_external_users_to_bypass_lobby="EveryoneInCompanyExcludingGuests",
        allow_pstn_users_to_bypass_lobby=False,
        meeting_chat_enabled_type="EnabledExceptAnonymous",
    )


def mock_get_global_messaging_policy(_):
    return GlobalMessagingPolicy(allow_security_end_user_reporting=True)


def mock_get_user_settings(_):
    return UserSettings(
        allow_external_access=False,
        allow_teams_consumer=False,
        allow_teams_consumer_inbound=False,
        external_access_with_trial_tenants="Blocked",
    )


def mock_get_global_external_access_policy(_):
    return ExternalAccessPolicy(
        enable_federation_access=False,
        enable_teams_consumer_access=False,
        enable_teams_consumer_inbound=False,
    )


class Test_Teams_Service:
    def test_get_client(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
        ):
            teams_client = Teams(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert teams_client.client.__class__.__name__ == "GraphServiceClient"
            assert teams_client.powershell.__class__.__name__ == "M365PowerShell"
            teams_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.teams.teams_service.Teams._get_teams_client_configuration",
        new=mock_get_teams_client_configuration,
    )
    def test_get_settings(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
        ):
            teams_client = Teams(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert teams_client.teams_settings == TeamsSettings(
                cloud_storage_settings=CloudStorageSettings(
                    allow_box=False,
                    allow_drop_box=False,
                    allow_egnyte=False,
                    allow_google_drive=False,
                    allow_share_file=False,
                ),
                allow_email_into_channel=True,
            )
            teams_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.teams.teams_service.Teams._get_user_settings",
        new=mock_get_user_settings,
    )
    def test_get_user_settings(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
        ):
            teams_client = Teams(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert teams_client.user_settings == UserSettings(
                allow_external_access=False,
                allow_teams_consumer=False,
                allow_teams_consumer_inbound=False,
                external_access_with_trial_tenants="Blocked",
            )
            teams_client.powershell.close()

    def test_get_user_settings_parses_external_access_with_trial_tenants(self):
        service = Teams.__new__(Teams)
        service.powershell = mock.MagicMock()
        service.powershell.get_user_settings.return_value = {
            "AllowFederatedUsers": True,
            "AllowTeamsConsumer": True,
            "AllowTeamsConsumerInbound": True,
            "ExternalAccessWithTrialTenants": "Allowed",
        }
        user_settings = Teams._get_user_settings(service)
        assert user_settings.external_access_with_trial_tenants == "Allowed"

    def test_get_user_settings_trial_tenants_defaults_to_blocked_when_absent(self):
        # Older MicrosoftTeams module versions do not return the property; the
        # parser assumes Microsoft's service default (Blocked).
        service = Teams.__new__(Teams)
        service.powershell = mock.MagicMock()
        service.powershell.get_user_settings.return_value = {
            "AllowFederatedUsers": True,
        }
        user_settings = Teams._get_user_settings(service)
        assert user_settings.external_access_with_trial_tenants == "Blocked"

    def test_get_global_external_access_policy(self):
        service = Teams.__new__(Teams)
        service.powershell = mock.MagicMock()
        service.powershell.get_global_external_access_policy.return_value = {
            "Identity": "Global",
            "EnableFederationAccess": False,
            "EnableTeamsConsumerAccess": False,
            "EnableTeamsConsumerInbound": False,
        }
        policy = Teams._get_global_external_access_policy(service)
        assert policy == ExternalAccessPolicy(
            enable_federation_access=False,
            enable_teams_consumer_access=False,
            enable_teams_consumer_inbound=False,
        )

    def test_get_global_external_access_policy_defaults_to_enabled_when_absent(self):
        # Microsoft's service defaults for the three Enable* properties are
        # True, so an absent property is treated as permissive.
        service = Teams.__new__(Teams)
        service.powershell = mock.MagicMock()
        service.powershell.get_global_external_access_policy.return_value = {
            "Identity": "Global",
        }
        policy = Teams._get_global_external_access_policy(service)
        assert policy == ExternalAccessPolicy(
            enable_federation_access=True,
            enable_teams_consumer_access=True,
            enable_teams_consumer_inbound=True,
        )

    def test_get_global_external_access_policy_returns_none_when_unavailable(self):
        service = Teams.__new__(Teams)
        service.powershell = mock.MagicMock()
        service.powershell.get_global_external_access_policy.return_value = {}
        policy = Teams._get_global_external_access_policy(service)
        assert policy is None

    @patch(
        "prowler.providers.m365.services.teams.teams_service.Teams._get_global_external_access_policy",
        new=mock_get_global_external_access_policy,
    )
    def test_get_external_access_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
        ):
            teams_client = Teams(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert teams_client.external_access_policy == ExternalAccessPolicy(
                enable_federation_access=False,
                enable_teams_consumer_access=False,
                enable_teams_consumer_inbound=False,
            )
            teams_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.teams.teams_service.Teams._get_global_meeting_policy",
        new=mock_get_global_meeting_policy,
    )
    def test_get_global_meeting_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
        ):
            teams_client = Teams(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert teams_client.global_meeting_policy == GlobalMeetingPolicy(
                allow_anonymous_users_to_join_meeting=False,
                allow_anonymous_users_to_start_meeting=False,
                allow_external_participant_give_request_control=False,
                allow_external_non_trusted_meeting_chat=False,
                allow_cloud_recording=False,
                designated_presenter_role_mode="EveryoneUserOverride",
                allow_external_users_to_bypass_lobby="EveryoneInCompanyExcludingGuests",
                allow_pstn_users_to_bypass_lobby=False,
                meeting_chat_enabled_type="EnabledExceptAnonymous",
            )
            teams_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.teams.teams_service.Teams._get_global_messaging_policy",
        new=mock_get_global_messaging_policy,
    )
    def test_get_global_messaging_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_microsoft_teams"
            ),
        ):
            teams_client = Teams(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert teams_client.global_messaging_policy == GlobalMessagingPolicy(
                allow_security_end_user_reporting=True
            )
