import asyncio
from types import SimpleNamespace
from unittest import mock
from unittest.mock import AsyncMock, MagicMock, patch

from prowler.providers.m365.models import M365IdentityInfo
from prowler.providers.m365.services.defender.defender_service import (
    AntiphishingPolicy,
    AntiphishingRule,
    ConnectionFilterPolicy,
    Defender,
    DefenderInboundSpamPolicy,
    DkimConfig,
    DomainDmarcConfiguration,
    InboundSpamRule,
    MalwarePolicy,
    MalwareRule,
    OutboundSpamPolicy,
    OutboundSpamRule,
    ReportSubmissionPolicy,
)
from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider


def mock_defender_get_malware_filter_policy(_):
    return [
        MalwarePolicy(
            enable_file_filter=False,
            identity="Policy1",
            enable_internal_sender_admin_notifications=False,
            internal_sender_admin_address="",
            file_types=[],
            is_default=True,
        ),
        MalwarePolicy(
            enable_file_filter=True,
            identity="Policy2",
            enable_internal_sender_admin_notifications=True,
            internal_sender_admin_address="security@example.com",
            file_types=["exe", "zip"],
            is_default=False,
        ),
    ]


def mock_defender_get_malware_filter_rule(_):
    return {
        "Policy1": MalwareRule(
            state="Enabled",
            priority=1,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
        "Policy2": MalwareRule(
            state="Disabled",
            priority=2,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
    }


def mock_defender_get_antiphishing_policy(_):
    return {
        "Policy1": AntiphishingPolicy(
            name="Policy1",
            spoof_intelligence=True,
            spoof_intelligence_action="Quarantine",
            dmarc_reject_action="Reject",
            dmarc_quarantine_action="Quarantine",
            safety_tips=True,
            unauthenticated_sender_action=True,
            show_tag=True,
            honor_dmarc_policy=True,
            default=False,
        ),
        "Policy2": AntiphishingPolicy(
            name="Policy2",
            spoof_intelligence=False,
            spoof_intelligence_action="None",
            dmarc_reject_action="None",
            dmarc_quarantine_action="None",
            safety_tips=False,
            unauthenticated_sender_action=False,
            show_tag=False,
            honor_dmarc_policy=False,
            default=True,
        ),
    }


def mock_defender_get_antiphishing_rules(_):
    return {
        "Policy1": AntiphishingRule(
            state="Enabled",
            priority=1,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
        "Policy2": AntiphishingRule(
            state="Disabled",
            priority=2,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
    }


def mock_defender_get_inbound_spam_policy(_):
    return [
        DefenderInboundSpamPolicy(
            identity="Policy1",
            allowed_sender_domains=[],
            default=False,
        ),
        DefenderInboundSpamPolicy(
            identity="Policy2",
            allowed_sender_domains=["example.com"],
            default=True,
        ),
    ]


def mock_defender_get_inbound_spam_rule(_):
    return {
        "Policy1": InboundSpamRule(
            state="Enabled",
            priority=1,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
        "Policy2": InboundSpamRule(
            state="Disabled",
            priority=2,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
    }


def mock_defender_get_connection_filter_policy(_):
    return ConnectionFilterPolicy(
        ip_allow_list=[],
        identity="Default",
        enable_safe_list=False,
    )


def mock_defender_get_dkim_config(_):
    return [
        DkimConfig(dkim_signing_enabled=True, id="domain1"),
        DkimConfig(dkim_signing_enabled=False, id="domain2"),
    ]


def mock_defender_get_report_submission_policy(_):
    return ReportSubmissionPolicy(
        id="DefaultReportSubmissionPolicy",
        identity="DefaultReportSubmissionPolicy",
        name="DefaultReportSubmissionPolicy",
        report_junk_to_customized_address=True,
        report_not_junk_to_customized_address=True,
        report_phish_to_customized_address=True,
        report_junk_addresses=[],
        report_not_junk_addresses=[],
        report_phish_addresses=[],
        report_chat_message_enabled=True,
        report_chat_message_to_customized_address_enabled=True,
    )


def mock_defender_get_outbound_spam_filter_policy(_):
    return {
        "Policy1": OutboundSpamPolicy(
            name="Policy1",
            notify_sender_blocked=True,
            notify_limit_exceeded=True,
            notify_limit_exceeded_addresses=["security@example.com"],
            notify_sender_blocked_addresses=["security@example.com"],
            auto_forwarding_mode="Off",
            default=False,
        ),
        "Policy2": OutboundSpamPolicy(
            name="Policy2",
            notify_sender_blocked=False,
            notify_limit_exceeded=False,
            notify_limit_exceeded_addresses=[],
            notify_sender_blocked_addresses=[],
            auto_forwarding_mode="On",
            default=True,
        ),
    }


def mock_defender_get_outbound_spam_filter_rule(_):
    return {
        "Policy1": OutboundSpamRule(
            state="Enabled",
            priority=1,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
        "Policy2": OutboundSpamRule(
            state="Disabled",
            priority=2,
            users=["test@example.com"],
            groups=["example_group"],
            domains=["example.com"],
        ),
    }


async def mock_defender_get_domain_dmarc_configurations(_):
    return {
        "domain1.com": DomainDmarcConfiguration(
            domain="domain1.com",
            dmarc_record="v=DMARC1; p=reject",
        ),
        "domain2.com": DomainDmarcConfiguration(
            domain="domain2.com",
            dmarc_record=None,
        ),
    }


class Test_Defender_Service:
    def test_get_client(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert defender_client.client.__class__.__name__ == "GraphServiceClient"
            assert defender_client.powershell.__class__.__name__ == "M365PowerShell"
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_malware_filter_policy",
        new=mock_defender_get_malware_filter_policy,
    )
    def test__get_malware_filter_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            malware_policies = defender_client.malware_policies
            assert (
                malware_policies[0].enable_internal_sender_admin_notifications is False
            )
            assert malware_policies[0].internal_sender_admin_address == ""
            assert malware_policies[0].enable_file_filter is False
            assert malware_policies[0].identity == "Policy1"
            assert malware_policies[0].file_types == []
            assert malware_policies[0].is_default is True
            assert malware_policies[1].enable_file_filter is True
            assert malware_policies[1].identity == "Policy2"
            assert (
                malware_policies[1].enable_internal_sender_admin_notifications is True
            )
            assert (
                malware_policies[1].internal_sender_admin_address
                == "security@example.com"
            )
            assert malware_policies[1].file_types == ["exe", "zip"]
            assert malware_policies[1].is_default is False
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_malware_filter_rule",
        new=mock_defender_get_malware_filter_rule,
    )
    def test__get_malware_filter_rule(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            malware_rules = defender_client.malware_rules
            assert malware_rules["Policy1"].state == "Enabled"
            assert malware_rules["Policy1"].priority == 1
            assert malware_rules["Policy1"].users == ["test@example.com"]
            assert malware_rules["Policy1"].groups == ["example_group"]
            assert malware_rules["Policy1"].domains == ["example.com"]
            assert malware_rules["Policy2"].state == "Disabled"
            assert malware_rules["Policy2"].priority == 2
            assert malware_rules["Policy2"].users == ["test@example.com"]
            assert malware_rules["Policy2"].groups == ["example_group"]
            assert malware_rules["Policy2"].domains == ["example.com"]
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_antiphishing_policy",
        new=mock_defender_get_antiphishing_policy,
    )
    def test_get_antiphishing_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            antiphishing_policies = defender_client.antiphishing_policies
            assert antiphishing_policies["Policy1"].name == "Policy1"
            assert antiphishing_policies["Policy1"].spoof_intelligence is True
            assert (
                antiphishing_policies["Policy1"].spoof_intelligence_action
                == "Quarantine"
            )
            assert antiphishing_policies["Policy1"].dmarc_reject_action == "Reject"
            assert (
                antiphishing_policies["Policy1"].dmarc_quarantine_action == "Quarantine"
            )
            assert antiphishing_policies["Policy1"].safety_tips is True
            assert (
                antiphishing_policies["Policy1"].unauthenticated_sender_action is True
            )
            assert antiphishing_policies["Policy1"].show_tag is True
            assert antiphishing_policies["Policy1"].honor_dmarc_policy is True
            assert antiphishing_policies["Policy1"].default is False
            assert antiphishing_policies["Policy2"].name == "Policy2"
            assert antiphishing_policies["Policy2"].spoof_intelligence is False
            assert antiphishing_policies["Policy2"].spoof_intelligence_action == "None"
            assert antiphishing_policies["Policy2"].dmarc_reject_action == "None"
            assert antiphishing_policies["Policy2"].dmarc_quarantine_action == "None"
            assert antiphishing_policies["Policy2"].safety_tips is False
            assert (
                antiphishing_policies["Policy2"].unauthenticated_sender_action is False
            )
            assert antiphishing_policies["Policy2"].show_tag is False
            assert antiphishing_policies["Policy2"].honor_dmarc_policy is False
            assert antiphishing_policies["Policy2"].default is True
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_antiphishing_rules",
        new=mock_defender_get_antiphishing_rules,
    )
    def test_get_antiphishing_rules(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            antiphishing_rules = defender_client.antiphishing_rules
            assert antiphishing_rules["Policy1"].state == "Enabled"
            assert antiphishing_rules["Policy1"].priority == 1
            assert antiphishing_rules["Policy1"].users == ["test@example.com"]
            assert antiphishing_rules["Policy1"].groups == ["example_group"]
            assert antiphishing_rules["Policy1"].domains == ["example.com"]
            assert antiphishing_rules["Policy2"].state == "Disabled"
            assert antiphishing_rules["Policy2"].priority == 2
            assert antiphishing_rules["Policy2"].users == ["test@example.com"]
            assert antiphishing_rules["Policy2"].groups == ["example_group"]
            assert antiphishing_rules["Policy2"].domains == ["example.com"]
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_connection_filter_policy",
        new=mock_defender_get_connection_filter_policy,
    )
    def test__get_connection_filter_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            connection_filter_policy = defender_client.connection_filter_policy
            assert connection_filter_policy.ip_allow_list == []
            assert connection_filter_policy.identity == "Default"
            assert connection_filter_policy.enable_safe_list is False
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_dkim_config",
        new=mock_defender_get_dkim_config,
    )
    def test_get_dkim_config(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            dkim_configs = defender_client.dkim_configurations
            assert dkim_configs[0].dkim_signing_enabled is True
            assert dkim_configs[0].id == "domain1"
            assert dkim_configs[1].dkim_signing_enabled is False
            assert dkim_configs[1].id == "domain2"
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_outbound_spam_filter_policy",
        new=mock_defender_get_outbound_spam_filter_policy,
    )
    def test_get_outbound_spam_filter_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            outbound_spam_policies = defender_client.outbound_spam_policies
            assert outbound_spam_policies["Policy1"].name == "Policy1"
            assert outbound_spam_policies["Policy1"].notify_sender_blocked is True
            assert outbound_spam_policies["Policy1"].notify_limit_exceeded is True
            assert outbound_spam_policies[
                "Policy1"
            ].notify_limit_exceeded_addresses == ["security@example.com"]
            assert outbound_spam_policies[
                "Policy1"
            ].notify_sender_blocked_addresses == ["security@example.com"]
            assert outbound_spam_policies["Policy1"].auto_forwarding_mode == "Off"
            assert outbound_spam_policies["Policy1"].default is False
            assert outbound_spam_policies["Policy2"].name == "Policy2"
            assert outbound_spam_policies["Policy2"].notify_sender_blocked is False
            assert outbound_spam_policies["Policy2"].notify_limit_exceeded is False
            assert (
                outbound_spam_policies["Policy2"].notify_limit_exceeded_addresses == []
            )
            assert (
                outbound_spam_policies["Policy2"].notify_sender_blocked_addresses == []
            )
            assert outbound_spam_policies["Policy2"].auto_forwarding_mode == "On"
            assert outbound_spam_policies["Policy2"].default is True
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_outbound_spam_filter_rule",
        new=mock_defender_get_outbound_spam_filter_rule,
    )
    def test_get_outbound_spam_filter_rule(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            outbound_spam_rules = defender_client.outbound_spam_rules
            assert outbound_spam_rules["Policy1"].state == "Enabled"
            assert outbound_spam_rules["Policy1"].priority == 1
            assert outbound_spam_rules["Policy1"].users == ["test@example.com"]
            assert outbound_spam_rules["Policy1"].groups == ["example_group"]
            assert outbound_spam_rules["Policy1"].domains == ["example.com"]
            assert outbound_spam_rules["Policy2"].state == "Disabled"
            assert outbound_spam_rules["Policy2"].priority == 2
            assert outbound_spam_rules["Policy2"].users == ["test@example.com"]
            assert outbound_spam_rules["Policy2"].groups == ["example_group"]
            assert outbound_spam_rules["Policy2"].domains == ["example.com"]
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_inbound_spam_filter_policy",
        new=mock_defender_get_inbound_spam_policy,
    )
    def test__get_inbound_spam_filter_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            inbound_spam_policies = defender_client.inbound_spam_policies
            assert inbound_spam_policies[0].allowed_sender_domains == []
            assert inbound_spam_policies[1].allowed_sender_domains == ["example.com"]
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_inbound_spam_filter_rule",
        new=mock_defender_get_inbound_spam_rule,
    )
    def test__get_inbound_spam_filter_rule(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            inbound_spam_rules = defender_client.inbound_spam_rules
            assert inbound_spam_rules["Policy1"].state == "Enabled"
            assert inbound_spam_rules["Policy1"].priority == 1
            assert inbound_spam_rules["Policy1"].users == ["test@example.com"]
            assert inbound_spam_rules["Policy1"].groups == ["example_group"]
            assert inbound_spam_rules["Policy1"].domains == ["example.com"]
            assert inbound_spam_rules["Policy2"].state == "Disabled"
            assert inbound_spam_rules["Policy2"].priority == 2
            assert inbound_spam_rules["Policy2"].users == ["test@example.com"]
            assert inbound_spam_rules["Policy2"].groups == ["example_group"]
            assert inbound_spam_rules["Policy2"].domains == ["example.com"]
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_report_submission_policy",
        new=mock_defender_get_report_submission_policy,
    )
    def test_get_report_submission_policy(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            report_submission_policy = defender_client.report_submission_policy
            assert report_submission_policy.report_junk_to_customized_address is True
            assert (
                report_submission_policy.report_not_junk_to_customized_address is True
            )
            assert report_submission_policy.report_phish_to_customized_address is True
            assert report_submission_policy.report_junk_addresses == []
            assert report_submission_policy.report_not_junk_addresses == []
            assert report_submission_policy.report_phish_addresses == []
            assert report_submission_policy.report_chat_message_enabled is True

    @patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_domain_dmarc_configurations",
        new=mock_defender_get_domain_dmarc_configurations,
    )
    def test_get_domain_dmarc_configurations(self):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online"
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            domain_dmarc_configurations = defender_client.domain_dmarc_configurations
            assert len(domain_dmarc_configurations) == 2
            assert (
                domain_dmarc_configurations["domain1.com"].dmarc_record
                == "v=DMARC1; p=reject"
            )
            assert domain_dmarc_configurations["domain2.com"].dmarc_record is None
            defender_client.powershell.close()

    def test_get_dmarc_txt_record_found(self):
        class FakeAnswer:
            def __init__(self, strings):
                self.strings = strings

        with mock.patch(
            "prowler.providers.m365.services.defender.defender_service.dns.asyncresolver.resolve",
            new=AsyncMock(return_value=[FakeAnswer([b"v=DMARC1; p=reject"])]),
        ):
            record, lookup_failed = asyncio.run(
                Defender._get_dmarc_txt_record("domain1.com")
            )
            assert record == "v=DMARC1; p=reject"
            assert lookup_failed is False

    def test_get_dmarc_txt_record_not_found(self):
        import dns.resolver

        with mock.patch(
            "prowler.providers.m365.services.defender.defender_service.dns.asyncresolver.resolve",
            new=AsyncMock(side_effect=dns.resolver.NXDOMAIN),
        ):
            record, lookup_failed = asyncio.run(
                Defender._get_dmarc_txt_record("domain2.com")
            )
            assert record is None
            # A confirmed absence, not an unverifiable lookup.
            assert lookup_failed is False

    def test_get_dmarc_txt_record_lookup_failed(self):
        import dns.exception

        with mock.patch(
            "prowler.providers.m365.services.defender.defender_service.dns.asyncresolver.resolve",
            new=AsyncMock(side_effect=dns.exception.Timeout),
        ):
            record, lookup_failed = asyncio.run(
                Defender._get_dmarc_txt_record("domain3.com")
            )
            assert record is None
            # A transient failure leaves the DMARC status unknown.
            assert lookup_failed is True

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_eop_protection_policy_rule",
        return_value=[
            {
                "Name": "Standard Preset Security Policy",
                "State": "Disabled",
                "SentTo": None,
                "SentToMemberOf": None,
                "RecipientDomainIs": "contoso.com",
            },
            {
                "Name": "Strict Preset Security Policy",
                "State": "Enabled",
                "SentTo": ["user@contoso.com"],
                "SentToMemberOf": None,
                "RecipientDomainIs": None,
            },
        ],
    )
    def test__get_eop_protection_policy_rules(self, _mock_get_eop_rules):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            eop_rules = defender_client.eop_protection_policy_rules
            assert len(eop_rules) == 2
            assert eop_rules[0].name == "Standard Preset Security Policy"
            assert eop_rules[0].state == "Disabled"
            assert eop_rules[0].sent_to == []
            assert eop_rules[0].recipient_domain_is == ["contoso.com"]
            assert eop_rules[1].name == "Strict Preset Security Policy"
            assert eop_rules[1].state == "Enabled"
            assert eop_rules[1].sent_to == ["user@contoso.com"]
            assert eop_rules[1].recipient_domain_is == []
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_atp_protection_policy_rule",
        return_value={
            "Name": "Strict Preset Security Policy",
            "State": "Enabled",
            "SentTo": None,
            "SentToMemberOf": None,
            "RecipientDomainIs": None,
        },
    )
    def test__get_atp_protection_policy_rules_single_dict(self, _mock_get_atp_rules):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            atp_rules = defender_client.atp_protection_policy_rules
            assert len(atp_rules) == 1
            assert atp_rules[0].name == "Strict Preset Security Policy"
            assert atp_rules[0].state == "Enabled"
            assert atp_rules[0].sent_to == []
            assert atp_rules[0].sent_to_member_of == []
            assert atp_rules[0].recipient_domain_is == []
            defender_client.powershell.close()

    @patch(
        "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.get_email_tenant_settings",
        return_value={
            "Identity": "Default",
            "EnablePriorityAccountProtection": True,
        },
    )
    def test__get_email_tenant_settings(self, _mock_get_email_tenant_settings):
        with (
            mock.patch(
                "prowler.providers.m365.lib.powershell.m365_powershell.M365PowerShell.connect_exchange_online",
                return_value=True,
            ),
        ):
            defender_client = Defender(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            email_tenant_settings = defender_client.email_tenant_settings
            assert email_tenant_settings.priority_account_protection_enabled is True
            defender_client.powershell.close()


def test_defender__get_domain_dmarc_configurations_handles_pagination():
    defender_service = Defender.__new__(Defender)

    domains_page_one = [
        SimpleNamespace(id="domain1.com", is_verified=True),
        SimpleNamespace(id="unverified.com", is_verified=False),
    ]
    domains_page_two = [
        SimpleNamespace(id="domain2.com", is_verified=True),
    ]

    domains_response_page_one = SimpleNamespace(
        value=domains_page_one,
        odata_next_link="next-link",
    )
    domains_response_page_two = SimpleNamespace(
        value=domains_page_two, odata_next_link=None
    )

    domains_with_url_builder = SimpleNamespace(
        get=AsyncMock(return_value=domains_response_page_two)
    )
    with_url_mock = MagicMock(return_value=domains_with_url_builder)

    domains_builder = SimpleNamespace(
        get=AsyncMock(return_value=domains_response_page_one),
        with_url=with_url_mock,
    )

    defender_service.client = SimpleNamespace(domains=domains_builder)

    with mock.patch(
        "prowler.providers.m365.services.defender.defender_service.Defender._get_dmarc_txt_record",
        new=AsyncMock(return_value=("v=DMARC1; p=reject", False)),
    ):
        domain_dmarc_configurations = asyncio.run(
            defender_service._get_domain_dmarc_configurations()
        )

    assert set(domain_dmarc_configurations) == {"domain1.com", "domain2.com"}
    assert (
        domain_dmarc_configurations["domain1.com"].dmarc_record == "v=DMARC1; p=reject"
    )
    assert domains_builder.get.await_count == 1
    assert domains_with_url_builder.get.await_count == 1
    with_url_mock.assert_called_once_with("next-link")


def test_defender__get_domain_dmarc_configurations_marks_discovery_failure():
    defender_service = Defender.__new__(Defender)
    defender_service.domain_discovery_failed = False

    domains_builder = SimpleNamespace(
        get=AsyncMock(side_effect=Exception("Graph domains request failed"))
    )
    defender_service.client = SimpleNamespace(domains=domains_builder)

    domain_dmarc_configurations = asyncio.run(
        defender_service._get_domain_dmarc_configurations()
    )

    # An empty result caused by a discovery failure must be distinguishable.
    assert domain_dmarc_configurations == {}
    assert defender_service.domain_discovery_failed is True


def test_defender_initializes_malware_rules_when_exchange_connection_fails():
    mock_powershell = MagicMock()
    mock_powershell.connect_exchange_online.return_value = False

    with (
        patch(
            "prowler.providers.m365.lib.service.service.M365PowerShell",
            return_value=mock_powershell,
        ),
        patch(
            "prowler.providers.m365.services.defender.defender_service.Defender._get_domain_dmarc_configurations",
            new=AsyncMock(return_value={}),
        ),
    ):
        defender = Defender(set_mocked_m365_provider())

    assert defender.malware_policies == []
    assert defender.malware_rules == {}
