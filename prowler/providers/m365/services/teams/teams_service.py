from typing import List

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.m365.lib.service.service import M365Service
from prowler.providers.m365.m365_provider import M365Provider


def _parse_allowed_domains(allowed_domains) -> List[str]:
    """Extract the allowed federation domains from the Teams settings output.

    ``Get-CsTenantFederationConfiguration`` renders ``AllowedDomains`` as a
    .NET union type: either the ``AllowAllKnownDomains`` marker (no domain
    restriction) or an allow list whose entries expose a ``Domain`` property.
    Depending on the MicrosoftTeams module version it is serialized as a
    string (``AllowAllKnownDomains`` or ``Domain=contoso.com, Domain=...``),
    as an object (``{"AllowedDomain": [{"Domain": "contoso.com"}]}``) or as a
    list of those entries. Only concrete domain names are returned: the
    ``AllowAllKnownDomains`` marker yields an empty list so unrestricted
    federation is never mistaken for an allow list.

    Args:
        allowed_domains: The ``AllowedDomains`` value from the settings.

    Returns:
        List[str]: The configured domain names, empty if none are configured.
    """
    if allowed_domains is None:
        return []
    if isinstance(allowed_domains, str):
        domains = []
        for token in allowed_domains.split(","):
            token = token.strip()
            if token.lower() in ("allowallknowndomains", "*"):
                continue
            if token.lower().startswith("domain="):
                token = token[len("domain=") :].strip()
            if token:
                domains.append(token)
        return domains
    if isinstance(allowed_domains, dict):
        if any(str(key).lower() == "allowallknowndomains" for key in allowed_domains):
            return []
        for key in ("AllowedDomain", "Domain"):
            if key in allowed_domains:
                return _parse_allowed_domains(allowed_domains[key])
        return []
    if isinstance(allowed_domains, (list, tuple)):
        domains = []
        for item in allowed_domains:
            domains.extend(_parse_allowed_domains(item))
        return domains
    return []


class Teams(M365Service):
    def __init__(self, provider: M365Provider):
        super().__init__(provider)
        self.teams_settings = None
        self.global_meeting_policy = None
        self.global_messaging_policy = None
        self.user_settings = None

        if self.powershell:
            if self.powershell.connect_microsoft_teams():
                self.teams_settings = self._get_teams_client_configuration()
                self.global_meeting_policy = self._get_global_meeting_policy()
                self.global_messaging_policy = self._get_global_messaging_policy()
                self.user_settings = self._get_user_settings()
            self.powershell.close()

    def _get_teams_client_configuration(self):
        logger.info("M365 - Getting Teams settings...")
        teams_settings = None
        try:
            settings = self.powershell.get_teams_settings()
            if settings:
                teams_settings = TeamsSettings(
                    cloud_storage_settings=CloudStorageSettings(
                        allow_box=settings.get("AllowBox", True),
                        allow_drop_box=settings.get("AllowDropBox", True),
                        allow_egnyte=settings.get("AllowEgnyte", True),
                        allow_google_drive=settings.get("AllowGoogleDrive", True),
                        allow_share_file=settings.get("AllowShareFile", True),
                    ),
                    allow_email_into_channel=settings.get(
                        "AllowEmailIntoChannel", True
                    ),
                )

        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return teams_settings

    def _get_global_meeting_policy(self):
        logger.info("M365 - Getting Teams global (org-wide default) meeting policy...")
        global_meeting_policy = None
        try:
            global_meeting_policy = self.powershell.get_global_meeting_policy()
            if global_meeting_policy:
                global_meeting_policy = GlobalMeetingPolicy(
                    allow_anonymous_users_to_join_meeting=global_meeting_policy.get(
                        "AllowAnonymousUsersToJoinMeeting", True
                    ),
                    allow_anonymous_users_to_start_meeting=global_meeting_policy.get(
                        "AllowAnonymousUsersToStartMeeting", True
                    ),
                    allow_external_participant_give_request_control=global_meeting_policy.get(
                        "AllowExternalParticipantGiveRequestControl", True
                    ),
                    allow_external_users_to_bypass_lobby=global_meeting_policy.get(
                        "AutoAdmittedUsers", "Everyone"
                    ),
                    allow_pstn_users_to_bypass_lobby=global_meeting_policy.get(
                        "AllowPSTNUsersToBypassLobby", True
                    ),
                    allow_external_non_trusted_meeting_chat=global_meeting_policy.get(
                        "AllowExternalNonTrustedMeetingChat", True
                    ),
                    allow_cloud_recording=global_meeting_policy.get(
                        "AllowCloudRecording", True
                    ),
                    designated_presenter_role_mode=global_meeting_policy.get(
                        "DesignatedPresenterRoleMode", "EveryoneUserOverride"
                    ),
                    allow_security_end_user_reporting=global_meeting_policy.get(
                        "AllowSecurityEndUserReporting", False
                    ),
                    meeting_chat_enabled_type=global_meeting_policy.get(
                        "MeetingChatEnabledType", "EnabledForEveryone"
                    ),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return global_meeting_policy

    def _get_global_messaging_policy(self):
        logger.info("M365 - Getting Teams global messaging policy...")
        global_messaging_policy = None
        try:
            global_messaging_policy = self.powershell.get_global_messaging_policy()
            if global_messaging_policy:
                global_messaging_policy = GlobalMessagingPolicy(
                    allow_security_end_user_reporting=global_messaging_policy.get(
                        "AllowSecurityEndUserReporting", False
                    ),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return global_messaging_policy

    def _get_user_settings(self):
        logger.info("M365 - Getting Teams user settings...")
        user_settings = None
        try:
            settings = self.powershell.get_user_settings()
            if settings:
                user_settings = UserSettings(
                    allow_external_access=settings.get("AllowFederatedUsers", True),
                    allowed_domains=_parse_allowed_domains(
                        settings.get("AllowedDomains")
                    ),
                    allow_teams_consumer=settings.get("AllowTeamsConsumer", True),
                    allow_teams_consumer_inbound=settings.get(
                        "AllowTeamsConsumerInbound", True
                    ),
                    external_access_with_trial_tenants=settings.get(
                        "ExternalAccessWithTrialTenants", "Blocked"
                    ),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return user_settings


class CloudStorageSettings(BaseModel):
    allow_box: bool
    allow_drop_box: bool
    allow_egnyte: bool
    allow_google_drive: bool
    allow_share_file: bool


class TeamsSettings(BaseModel):
    cloud_storage_settings: CloudStorageSettings
    allow_email_into_channel: bool = True


class GlobalMeetingPolicy(BaseModel):
    allow_anonymous_users_to_join_meeting: bool = True
    allow_anonymous_users_to_start_meeting: bool = True
    allow_external_participant_give_request_control: bool = True
    allow_external_non_trusted_meeting_chat: bool = True
    allow_cloud_recording: bool = True
    designated_presenter_role_mode: str = "EveryoneUserOverride"
    allow_external_users_to_bypass_lobby: str = "Everyone"
    allow_pstn_users_to_bypass_lobby: bool = True
    meeting_chat_enabled_type: str = "EnabledForEveryone"


class GlobalMessagingPolicy(BaseModel):
    allow_security_end_user_reporting: bool = False


class UserSettings(BaseModel):
    allow_external_access: bool = True
    allowed_domains: List[str] = []
    allow_teams_consumer: bool = True
    allow_teams_consumer_inbound: bool = True
    # Microsoft's service default for ExternalAccessWithTrialTenants is Blocked,
    # so an absent property is assumed to be in the default (secure) state.
    external_access_with_trial_tenants: str = "Blocked"
