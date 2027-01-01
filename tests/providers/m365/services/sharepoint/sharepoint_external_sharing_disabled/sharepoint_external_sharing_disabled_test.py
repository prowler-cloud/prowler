import uuid
from unittest import mock

from prowler.providers.m365.services.sharepoint.sharepoint_service import (
    SharePointSettings,
)
from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


class Test_sharepoint_external_sharing_disabled:
    def test_external_sharing_disabled(self):
        sharepoint_client = mock.MagicMock

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.sharepoint.sharepoint_external_sharing_disabled.sharepoint_external_sharing_disabled.sharepoint_client",
                new=sharepoint_client,
            ),
        ):
            from prowler.providers.m365.services.sharepoint.sharepoint_external_sharing_disabled.sharepoint_external_sharing_disabled import (
                sharepoint_external_sharing_disabled,
            )

            sharepoint_client.settings = SharePointSettings(
                sharingCapability="Disabled",
                sharingAllowedDomainList=[],
                sharingBlockedDomainList=[],
                sharingDomainRestrictionMode="none",
                resharingEnabled=False,
                legacyAuth=False,
                allowedDomainGuidsForSyncApp=[uuid.uuid4()],
            )
            sharepoint_client.tenant_domain = DOMAIN

            check = sharepoint_external_sharing_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert result[0].status_extended == (
                "External sharing is disabled in SharePoint and OneDrive (only people in the organization can access shared content)."
            )
            assert result[0].resource_id == "sharepointSettings"
            assert result[0].resource_name == "SharePoint Settings"
            assert result[0].location == "global"
            assert result[0].resource == sharepoint_client.settings.dict()

    def test_external_sharing_guest_only_fails(self):
        sharepoint_client = mock.MagicMock

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.sharepoint.sharepoint_external_sharing_disabled.sharepoint_external_sharing_disabled.sharepoint_client",
                new=sharepoint_client,
            ),
        ):
            from prowler.providers.m365.services.sharepoint.sharepoint_external_sharing_disabled.sharepoint_external_sharing_disabled import (
                sharepoint_external_sharing_disabled,
            )

            sharepoint_client.settings = SharePointSettings(
                sharingCapability="ExistingExternalUserSharingOnly",
                sharingAllowedDomainList=[],
                sharingBlockedDomainList=[],
                sharingDomainRestrictionMode="none",
                resharingEnabled=False,
                legacyAuth=False,
                allowedDomainGuidsForSyncApp=[uuid.uuid4()],
            )
            sharepoint_client.tenant_domain = DOMAIN

            check = sharepoint_external_sharing_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert "ExistingExternalUserSharingOnly" in result[0].status_extended
            assert result[0].resource_id == "sharepointSettings"
            assert result[0].resource_name == "SharePoint Settings"
            assert result[0].location == "global"

    def test_empty_settings(self):
        sharepoint_client = mock.MagicMock
        sharepoint_client.settings = None
        sharepoint_client.tenant_domain = DOMAIN

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.sharepoint.sharepoint_external_sharing_disabled.sharepoint_external_sharing_disabled.sharepoint_client",
                new=sharepoint_client,
            ),
        ):
            from prowler.providers.m365.services.sharepoint.sharepoint_external_sharing_disabled.sharepoint_external_sharing_disabled import (
                sharepoint_external_sharing_disabled,
            )

            check = sharepoint_external_sharing_disabled()
            result = check.execute()
            assert len(result) == 0
