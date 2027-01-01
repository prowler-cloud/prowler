from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import pytest
from botocore.stub import Stubber
from moto import mock_aws

from prowler.providers.aws.services.ssm.ssm_service import SSM
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

SETTING_ID = "/ssm/documents/console/public-sharing-permission"


@pytest.fixture
def ssm_scan():
    """Run the check with two mocked SSM endpoints and no owned documents."""
    with mock_aws():
        provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1],
            scan_unused_services=False,
        )
        service = SSM(provider)
        with (
            # Keep the shared client configurable by other SSM tests.
            patch(
                "prowler.providers.aws.services.ssm.ssm_service.SSM",
                new=MagicMock,
            ),
            patch(
                "prowler.providers.aws.services.ssm.ssm_account_document_block_public_sharing_enabled.ssm_account_document_block_public_sharing_enabled.ssm_client",
                new=service,
            ),
            ExitStack() as stack,
        ):
            from prowler.providers.aws.services.ssm.ssm_account_document_block_public_sharing_enabled.ssm_account_document_block_public_sharing_enabled import (
                ssm_account_document_block_public_sharing_enabled,
            )

            stubs = {
                region: stack.enter_context(Stubber(client))
                for region, client in service.regional_clients.items()
            }
            yield ssm_account_document_block_public_sharing_enabled(), service, stubs
            for stub in stubs.values():
                stub.assert_no_pending_responses()


class Test_ssm_account_document_block_public_sharing_enabled:
    def test_reports_each_region_without_owned_documents(self, ssm_scan):
        check, service, stubs = ssm_scan
        assert not service.documents

        stubs[AWS_REGION_US_EAST_1].add_response(
            "get_service_setting",
            {"ServiceSetting": {"Status": "Customized", "SettingValue": "Disable"}},
            {"SettingId": SETTING_ID},
        )
        stubs[AWS_REGION_EU_WEST_1].add_response(
            "get_service_setting",
            {"ServiceSetting": {"Status": "Default", "SettingValue": "Enable"}},
            {"SettingId": SETTING_ID},
        )

        findings = check.execute()

        assert len(findings) == 2
        by_region = {finding.region: finding for finding in findings}
        assert by_region[AWS_REGION_US_EAST_1].status == "PASS"
        assert by_region[AWS_REGION_US_EAST_1].status_extended == (
            f"SSM document block public sharing is enabled in {AWS_REGION_US_EAST_1}."
        )
        assert by_region[AWS_REGION_EU_WEST_1].status == "FAIL"
        assert by_region[AWS_REGION_EU_WEST_1].status_extended == (
            f"SSM document block public sharing is disabled in {AWS_REGION_EU_WEST_1}."
        )
        for region, finding in by_region.items():
            assert finding.resource_id == AWS_ACCOUNT_NUMBER
            assert finding.resource_arn == (
                f"arn:aws:ssm:{region}:{AWS_ACCOUNT_NUMBER}:servicesetting{SETTING_ID}"
            )

    @pytest.mark.parametrize(
        "response",
        [
            {},
            {"ServiceSetting": {"Status": "Default"}},
            {"ServiceSetting": {"Status": "Default", "SettingValue": "Unknown"}},
            {"ServiceSetting": {"SettingValue": "Disable"}},
            {"ServiceSetting": {"Status": "PendingUpdate", "SettingValue": "Disable"}},
        ],
    )
    def test_skips_unavailable_settings(self, ssm_scan, response):
        check, _, stubs = ssm_scan
        for stub in stubs.values():
            stub.add_response(
                "get_service_setting", response, {"SettingId": SETTING_ID}
            )

        assert check.execute() == []

    def test_access_denied_in_one_region_does_not_hide_other_findings(self, ssm_scan):
        check, _, stubs = ssm_scan
        stubs[AWS_REGION_US_EAST_1].add_client_error(
            "get_service_setting",
            service_error_code="AccessDeniedException",
            http_status_code=403,
            expected_params={"SettingId": SETTING_ID},
        )
        stubs[AWS_REGION_EU_WEST_1].add_response(
            "get_service_setting",
            {"ServiceSetting": {"Status": "Default", "SettingValue": "Enable"}},
            {"SettingId": SETTING_ID},
        )

        findings = check.execute()

        assert len(findings) == 1
        assert findings[0].region == AWS_REGION_EU_WEST_1
        assert findings[0].status == "FAIL"

    def test_only_fetches_selected_service_setting_and_refreshes_it(self, ssm_scan):
        check, service, stubs = ssm_scan
        service.audit_resources = [
            f"arn:aws:ssm:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:servicesetting{SETTING_ID}"
        ]
        for value in ("Disable", "Enable"):
            stubs[AWS_REGION_US_EAST_1].add_response(
                "get_service_setting",
                {"ServiceSetting": {"Status": "Customized", "SettingValue": value}},
                {"SettingId": SETTING_ID},
            )

        with patch.object(
            service.regional_clients[AWS_REGION_EU_WEST_1], "get_service_setting"
        ) as excluded_lookup:
            initial_findings = check.execute()
            refreshed_findings = check.execute()

        excluded_lookup.assert_not_called()
        assert [finding.status for finding in initial_findings] == ["PASS"]
        assert [finding.status for finding in refreshed_findings] == ["FAIL"]
