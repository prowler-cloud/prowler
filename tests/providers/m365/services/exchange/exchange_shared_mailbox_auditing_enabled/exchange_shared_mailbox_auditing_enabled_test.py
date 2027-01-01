from unittest import mock

from prowler.providers.m365.services.exchange.exchange_service import (
    MailboxAuditProperties,
    SharedMailbox,
)
from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


class Test_exchange_shared_mailbox_auditing_enabled:
    def test_no_shared_mailboxes(self):
        exchange_client = mock.MagicMock()
        exchange_client.audited_tenant = "audited_tenant"
        exchange_client.audited_domain = DOMAIN
        exchange_client.shared_mailboxes = []
        exchange_client.mailbox_audit_properties = []

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.exchange.exchange_shared_mailbox_auditing_enabled.exchange_shared_mailbox_auditing_enabled.exchange_client",
                new=exchange_client,
            ),
        ):
            from prowler.providers.m365.services.exchange.exchange_shared_mailbox_auditing_enabled.exchange_shared_mailbox_auditing_enabled import (
                exchange_shared_mailbox_auditing_enabled,
            )

            check = exchange_shared_mailbox_auditing_enabled()
            result = check.execute()
            assert len(result) == 0

    def test_shared_mailbox_auditing_enabled(self):
        exchange_client = mock.MagicMock()
        exchange_client.audited_tenant = "audited_tenant"
        exchange_client.audited_domain = DOMAIN
        exchange_client.shared_mailboxes = [
            SharedMailbox(
                name="Support Mailbox",
                user_principal_name=f"support@{DOMAIN}",
                external_directory_object_id="11111111-1111-1111-1111-111111111111",
                identity="support-id",
            )
        ]
        exchange_client.mailbox_audit_properties = [
            MailboxAuditProperties(
                name=f"support@{DOMAIN}",
                audit_enabled=True,
                audit_admin=["SendAs"],
                audit_delegate=["SendOnBehalf"],
                audit_owner=["MailboxLogin"],
                audit_log_age=90,
                identity="support-id",
            )
        ]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.exchange.exchange_shared_mailbox_auditing_enabled.exchange_shared_mailbox_auditing_enabled.exchange_client",
                new=exchange_client,
            ),
        ):
            from prowler.providers.m365.services.exchange.exchange_shared_mailbox_auditing_enabled.exchange_shared_mailbox_auditing_enabled import (
                exchange_shared_mailbox_auditing_enabled,
            )

            check = exchange_shared_mailbox_auditing_enabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "Mailbox auditing is enabled for shared mailbox Support Mailbox."
            )
            assert result[0].resource_name == "Support Mailbox"
            assert result[0].resource_id == "support-id"
            assert result[0].location == "global"

    def test_shared_mailbox_auditing_disabled(self):
        exchange_client = mock.MagicMock()
        exchange_client.audited_tenant = "audited_tenant"
        exchange_client.audited_domain = DOMAIN
        exchange_client.shared_mailboxes = [
            SharedMailbox(
                name="Billing Mailbox",
                user_principal_name=f"billing@{DOMAIN}",
                external_directory_object_id="22222222-2222-2222-2222-222222222222",
                identity="billing-id",
            )
        ]
        exchange_client.mailbox_audit_properties = [
            MailboxAuditProperties(
                name=f"billing@{DOMAIN}",
                audit_enabled=False,
                audit_admin=[],
                audit_delegate=[],
                audit_owner=[],
                audit_log_age=90,
                identity="billing-id",
            )
        ]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch("prowler.providers.m365.lib.service.service.M365PowerShell"),
            mock.patch(
                "prowler.providers.m365.services.exchange.exchange_shared_mailbox_auditing_enabled.exchange_shared_mailbox_auditing_enabled.exchange_client",
                new=exchange_client,
            ),
        ):
            from prowler.providers.m365.services.exchange.exchange_shared_mailbox_auditing_enabled.exchange_shared_mailbox_auditing_enabled import (
                exchange_shared_mailbox_auditing_enabled,
            )

            check = exchange_shared_mailbox_auditing_enabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "Mailbox auditing is not enabled for shared mailbox Billing Mailbox."
            )
            assert result[0].resource_name == "Billing Mailbox"
            assert result[0].resource_id == "billing-id"
            assert result[0].location == "global"
