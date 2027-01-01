from unittest import mock
from unittest.mock import patch

import pytest

from prowler.providers.m365.models import M365IdentityInfo
from prowler.providers.m365.services.exchange.exchange_service import (
    Exchange,
    ExternalMailConfig,
    MailboxAuditConfig,
    MailboxAuditProperties,
    Organization,
    RoleAssignmentPolicy,
    SharedMailbox,
    TransportConfig,
    TransportRule,
)
from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


def mock_exchange_get_organization_config(_):
    return Organization(
        audit_disabled=True,
        name="test",
        guid="test",
        oauth_enabled=True,
        mailtips_enabled=True,
        mailtips_external_recipient_enabled=False,
        mailtips_group_metrics_enabled=True,
        mailtips_large_audience_threshold=25,
        reject_direct_send=True,
    )


def mock_exchange_get_mailbox_audit_config(_):
    return [
        MailboxAuditConfig(name="test", id="test", audit_bypass_enabled=False),
        MailboxAuditConfig(name="test2", id="test2", audit_bypass_enabled=True),
    ]


def mock_exchange_get_external_mail_config(_):
    return [
        ExternalMailConfig(
            identity="test",
            external_mail_tag_enabled=True,
        ),
        ExternalMailConfig(
            identity="test2",
            external_mail_tag_enabled=False,
        ),
    ]


def mock_exchange_get_transport_rules(_):
    return [
        TransportRule(
            name="test",
            scl=-1,
            sender_domain_is=["example.com"],
            redirect_message_to=None,
        ),
        TransportRule(
            name="test2",
            scl=0,
            sender_domain_is=["example.com"],
            redirect_message_to=["test@example.com"],
        ),
    ]


def mock_exchange_get_transport_config(_):
    return TransportConfig(
        smtp_auth_disabled=True,
    )


def mock_exchange_get_role_assignment_policies(_):
    return [
        RoleAssignmentPolicy(
            name="Default Role Assignment Policy",
            id="12345678-1234-1234-1234",
            assigned_roles=[
                "MyProfileInformation",
                "MyDistributionGroupMembership",
                "MyRetentionPolicies",
                "MyDistributionGroups",
                "MyVoiceMail",
            ],
        ),
        RoleAssignmentPolicy(
            name="Test Policy",
            id="12345678-1234-1234",
            assigned_roles=[],
        ),
    ]


def mock_exchange_get_mailbox_audit_properties(_):
    return [
        MailboxAuditProperties(
            name="User1",
            audit_enabled=False,
            audit_admin=[
                "Update",
                "MoveToDeletedItems",
                "SoftDelete",
                "HardDelete",
                "SendAs",
                "SendOnBehalf",
                "Create",
                "UpdateFolderPermissions",
                "UpdateInboxRules",
                "UpdateCalendarDelegation",
                "ApplyRecord",
                "MailItemsAccessed",
                "Send",
            ],
            audit_delegate=[
                "Update",
                "MoveToDeletedItems",
                "SoftDelete",
                "HardDelete",
                "SendAs",
                "SendOnBehalf",
                "Create",
                "UpdateFolderPermissions",
                "UpdateInboxRules",
                "ApplyRecord",
                "MailItemsAccessed",
            ],
            audit_owner=[
                "Update",
                "MoveToDeletedItems",
                "SoftDelete",
                "HardDelete",
                "UpdateFolderPermissions",
                "UpdateInboxRules",
                "UpdateCalendarDelegation",
                "ApplyRecord",
                "MailItemsAccessed",
                "Send",
            ],
            audit_log_age=90,
            identity="test",
        )
    ]


def mock_exchange_get_shared_mailboxes(_):
    return [
        SharedMailbox(
            name="Support Mailbox",
            user_principal_name="support@contoso.com",
            external_directory_object_id="12345678-1234-1234-1234-123456789012",
            identity="support@contoso.com",
        ),
        SharedMailbox(
            name="Info Mailbox",
            user_principal_name="info@contoso.com",
            external_directory_object_id="87654321-4321-4321-4321-210987654321",
            identity="info@contoso.com",
        ),
    ]


async def mock_exchange_get_total_paid_licenses(_):
    return 6000


async def mock_exchange_get_total_paid_licenses_none(_):
    return None


@patch(
    "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_total_paid_licenses",
    new=mock_exchange_get_total_paid_licenses,
)
class Test_Exchange_Service:
    def test_get_client(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert exchange_client.client.__class__.__name__ == "GraphServiceClient"
            assert exchange_client.powershell.__class__.__name__ == "M365PowerShell"
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_organization_config",
        new=mock_exchange_get_organization_config,
    )
    def test_get_organization_config(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            organization_config = exchange_client.organization_config
            assert organization_config.name == "test"
            assert organization_config.guid == "test"
            assert organization_config.audit_disabled is True
            assert organization_config.oauth_enabled is True
            assert organization_config.mailtips_enabled is True
            assert organization_config.mailtips_external_recipient_enabled is False
            assert organization_config.mailtips_group_metrics_enabled is True
            assert organization_config.mailtips_large_audience_threshold == 25
            assert organization_config.total_paid_licenses == 6000
            assert organization_config.reject_direct_send is True

            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_organization_config",
        return_value={
            "Name": "test-org",
            "Guid": "org-guid",
            "RejectDirectSend": True,
        },
    )
    def test_get_organization_config_reject_direct_send(
        self, _mock_get_organization_config
    ):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert exchange_client.organization_config.reject_direct_send is True
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_organization_config",
        return_value={
            "Name": "test-org",
            "Guid": "org-guid",
            "RejectDirectSend": None,
        },
    )
    def test_get_organization_config_reject_direct_send_null(
        self, _mock_get_organization_config
    ):
        # Null means the setting was never configured; it must keep the
        # platform default (disabled).
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert exchange_client.organization_config.reject_direct_send is False
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_mailbox_audit_config",
        new=mock_exchange_get_mailbox_audit_config,
    )
    def test_get_mailbox_audit_config(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailbox_audit_config = exchange_client.mailboxes_config
            assert len(mailbox_audit_config) == 2
            assert mailbox_audit_config[0].name == "test"
            assert mailbox_audit_config[0].id == "test"
            assert mailbox_audit_config[0].audit_bypass_enabled is False
            assert mailbox_audit_config[1].name == "test2"
            assert mailbox_audit_config[1].id == "test2"
            assert mailbox_audit_config[1].audit_bypass_enabled is True

            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_external_mail_config",
        new=mock_exchange_get_external_mail_config,
    )
    def test_get_external_mail_config(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            external_mail_config = exchange_client.external_mail_config
            assert len(external_mail_config) == 2
            assert external_mail_config[0].identity == "test"
            assert external_mail_config[0].external_mail_tag_enabled is True
            assert external_mail_config[1].identity == "test2"
            assert external_mail_config[1].external_mail_tag_enabled is False
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_transport_rules",
        new=mock_exchange_get_transport_rules,
    )
    def test_get_transport_rules(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            transport_rules = exchange_client.transport_rules
            assert len(transport_rules) == 2
            assert transport_rules[0].name == "test"
            assert transport_rules[0].scl == -1
            assert transport_rules[0].sender_domain_is == ["example.com"]
            assert transport_rules[0].redirect_message_to is None
            assert transport_rules[1].name == "test2"
            assert transport_rules[1].scl == 0
            assert transport_rules[1].sender_domain_is == ["example.com"]
            assert transport_rules[1].redirect_message_to == ["test@example.com"]

            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_mailbox_policy",
        return_value=[
            {
                "Id": "test",
                "AdditionalStorageProvidersAvailable": True,
                "IsDefault": True,
                "PersonalAccountsEnabled": False,
                "PersonalAccountCalendarsEnabled": False,
            }
        ],
    )
    def test_get_mailbox_policy(self, _mock_get_mailbox_policy):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailbox_policies = exchange_client.mailbox_policies
            assert len(mailbox_policies) == 1
            assert mailbox_policies[0].id == "test"
            assert mailbox_policies[0].additional_storage_enabled is True
            assert mailbox_policies[0].is_default is True
            assert mailbox_policies[0].personal_accounts_enabled is False
            assert mailbox_policies[0].personal_account_calendars_enabled is False
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_mailbox_policy",
        return_value={
            "Id": "test_single",
            "AdditionalStorageProvidersAvailable": False,
        },
    )
    def test_get_mailbox_policy_single_dict(self, _mock_get_mailbox_policy):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailbox_policies = exchange_client.mailbox_policies
            assert len(mailbox_policies) == 1
            assert mailbox_policies[0].id == "test_single"
            assert mailbox_policies[0].additional_storage_enabled is False
            assert mailbox_policies[0].is_default is False
            assert mailbox_policies[0].personal_accounts_enabled is True
            assert mailbox_policies[0].personal_account_calendars_enabled is True
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_mailbox_policy",
        return_value={
            "Id": "OwaMailboxPolicy-Default",
            "AdditionalStorageProvidersAvailable": True,
            "IsDefault": True,
            "PersonalAccountsEnabled": None,
            "PersonalAccountCalendarsEnabled": None,
        },
    )
    def test_get_mailbox_policy_null_personal_accounts(self, _mock_get_mailbox_policy):
        # Tenants where the personal accounts settings were never configured
        # return null; null must keep the platform default (enabled).
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailbox_policies = exchange_client.mailbox_policies
            assert len(mailbox_policies) == 1
            assert mailbox_policies[0].id == "OwaMailboxPolicy-Default"
            assert mailbox_policies[0].is_default is True
            assert mailbox_policies[0].personal_accounts_enabled is True
            assert mailbox_policies[0].personal_account_calendars_enabled is True
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_transport_config",
        new=mock_exchange_get_transport_config,
    )
    def test_get_transport_config(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            transport_config = exchange_client.transport_config
            assert transport_config.smtp_auth_disabled is True

            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_mailbox_audit_properties",
        new=mock_exchange_get_mailbox_audit_properties,
    )
    def test_get_mailbox_audit_properties(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailbox_audit_properties = exchange_client.mailbox_audit_properties
            assert len(mailbox_audit_properties) == 1
            assert mailbox_audit_properties[0].name == "User1"
            assert mailbox_audit_properties[0].audit_enabled is False
            assert mailbox_audit_properties[0].audit_admin == [
                "Update",
                "MoveToDeletedItems",
                "SoftDelete",
                "HardDelete",
                "SendAs",
                "SendOnBehalf",
                "Create",
                "UpdateFolderPermissions",
                "UpdateInboxRules",
                "UpdateCalendarDelegation",
                "ApplyRecord",
                "MailItemsAccessed",
                "Send",
            ]
            assert mailbox_audit_properties[0].audit_delegate == [
                "Update",
                "MoveToDeletedItems",
                "SoftDelete",
                "HardDelete",
                "SendAs",
                "SendOnBehalf",
                "Create",
                "UpdateFolderPermissions",
                "UpdateInboxRules",
                "ApplyRecord",
                "MailItemsAccessed",
            ]
            assert mailbox_audit_properties[0].audit_owner == [
                "Update",
                "MoveToDeletedItems",
                "SoftDelete",
                "HardDelete",
                "UpdateFolderPermissions",
                "UpdateInboxRules",
                "UpdateCalendarDelegation",
                "ApplyRecord",
                "MailItemsAccessed",
                "Send",
            ]
            assert mailbox_audit_properties[0].audit_log_age == 90
            assert mailbox_audit_properties[0].identity == "test"
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_role_assignment_policies",
        new=mock_exchange_get_role_assignment_policies,
    )
    def test_get_role_assignment_policies(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            role_assignment_policies = exchange_client.role_assignment_policies
            assert len(role_assignment_policies) == 2
            assert role_assignment_policies[0].name == "Default Role Assignment Policy"
            assert role_assignment_policies[0].id == "12345678-1234-1234-1234"
            assert role_assignment_policies[0].assigned_roles == [
                "MyProfileInformation",
                "MyDistributionGroupMembership",
                "MyRetentionPolicies",
                "MyDistributionGroups",
                "MyVoiceMail",
            ]
            assert role_assignment_policies[1].name == "Test Policy"
            assert role_assignment_policies[1].id == "12345678-1234-1234"
            assert role_assignment_policies[1].assigned_roles == []

            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.exchange.exchange_service.Exchange._get_shared_mailboxes",
        new=mock_exchange_get_shared_mailboxes,
    )
    def test_get_shared_mailboxes(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            shared_mailboxes = exchange_client.shared_mailboxes
            assert len(shared_mailboxes) == 2
            assert shared_mailboxes[0].name == "Support Mailbox"
            assert shared_mailboxes[0].user_principal_name == "support@contoso.com"
            assert (
                shared_mailboxes[0].external_directory_object_id
                == "12345678-1234-1234-1234-123456789012"
            )
            assert shared_mailboxes[0].identity == "support@contoso.com"
            assert shared_mailboxes[1].name == "Info Mailbox"
            assert shared_mailboxes[1].user_principal_name == "info@contoso.com"
            assert (
                shared_mailboxes[1].external_directory_object_id
                == "87654321-4321-4321-4321-210987654321"
            )
            assert shared_mailboxes[1].identity == "info@contoso.com"

            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_mailboxes",
        return_value=[
            {
                "Identity": "user1@contoso.com",
                "DisplayName": "User One",
                "PrimarySmtpAddress": "user1@contoso.com",
                "RecipientTypeDetails": "UserMailbox",
            },
            {
                "Identity": "room@contoso.com",
                "DisplayName": "Boardroom",
                "PrimarySmtpAddress": "room@contoso.com",
                "RecipientTypeDetails": "RoomMailbox",
            },
            {
                "Identity": "DiscoverySearchMailbox{D919BA05}",
                "DisplayName": "Discovery Search Mailbox",
                "PrimarySmtpAddress": "DiscoverySearchMailbox@contoso.onmicrosoft.com",
                "RecipientTypeDetails": "DiscoveryMailbox",
            },
            {
                "Identity": "SystemMailbox{1f05a927}",
                "DisplayName": "Microsoft Exchange",
                "PrimarySmtpAddress": "SystemMailbox@contoso.onmicrosoft.com",
                "RecipientTypeDetails": "SystemMailbox",
            },
        ],
    )
    def test_get_mailboxes_excludes_system_types(self, _mock_get_mailboxes):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailboxes = exchange_client.mailboxes
            assert mailboxes is not None
            assert len(mailboxes) == 2
            identities = {m.identity for m in mailboxes}
            assert identities == {"user1@contoso.com", "room@contoso.com"}
            assert all(
                m.recipient_type_details not in {"DiscoveryMailbox", "SystemMailbox"}
                for m in mailboxes
            )
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_mailboxes",
        return_value={
            "Identity": "user1@contoso.com",
            "DisplayName": "User One",
            "PrimarySmtpAddress": "user1@contoso.com",
            "RecipientTypeDetails": "UserMailbox",
        },
    )
    def test_get_mailboxes_single_dict(self, _mock_get_mailboxes):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            mailboxes = exchange_client.mailboxes
            assert mailboxes is not None
            assert len(mailboxes) == 1
            assert mailboxes[0].identity == "user1@contoso.com"
            exchange_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_mailboxes",
        side_effect=Exception("Get-EXOMailbox failed"),
    )
    def test_get_mailboxes_returns_none_on_exception(self, _mock_get_mailboxes):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert exchange_client.mailboxes is None
            exchange_client.powershell.close()

    def test_get_total_paid_licenses_none(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
            mock.patch.object(
                Exchange,
                "_get_organization_config",
                mock_exchange_get_organization_config,
            ),
            mock.patch.object(
                Exchange,
                "_get_total_paid_licenses",
                mock_exchange_get_total_paid_licenses_none,
            ),
        ):
            exchange_client = Exchange(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert exchange_client.organization_config.total_paid_licenses is None
            exchange_client.powershell.close()

    @pytest.mark.parametrize(
        "rule_payload,expected_state",
        [
            ({"Name": "RuleEnabledStr", "SetSCL": -1, "State": "Enabled"}, "Enabled"),
            (
                {"Name": "RuleDisabledStr", "SetSCL": -1, "State": "Disabled"},
                "Disabled",
            ),
            ({"Name": "RuleEnabledInt", "SetSCL": -1, "State": 0}, "Enabled"),
            ({"Name": "RuleDisabledInt", "SetSCL": -1, "State": 1}, "Disabled"),
            ({"Name": "RuleNullState", "SetSCL": -1, "State": None}, "Enabled"),
            ({"Name": "RuleMissingState", "SetSCL": -1}, "Enabled"),
        ],
    )
    def test_get_transport_rules_parses_state(self, rule_payload, expected_state):
        exchange_service = Exchange.__new__(Exchange)
        exchange_service.powershell = mock.MagicMock()
        exchange_service.powershell.get_transport_rules.return_value = [rule_payload]

        transport_rules = exchange_service._get_transport_rules()

        assert len(transport_rules) == 1
        assert transport_rules[0].name == rule_payload["Name"]
        assert transport_rules[0].state == expected_state
