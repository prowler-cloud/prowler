from datetime import timedelta
from unittest.mock import MagicMock, call, patch

import pytest
import requests

from prowler.providers.azure.models import AzureRegionConfig
from prowler.providers.azure.services.defender.defender_service import (
    Assesment,
    AutoProvisioningSetting,
    Defender,
    IoTSecuritySolution,
    JITPolicy,
    Pricing,
    SecurityContactConfiguration,
    Setting,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    RESOURCE_GROUP,
    RESOURCE_GROUP_LIST,
    set_mocked_azure_provider,
)


def mock_defender_get_pricings(_):
    return {
        AZURE_SUBSCRIPTION_ID: {
            "Standard": Pricing(
                resource_id="resource_id",
                resource_name="resource_name",
                pricing_tier="pricing_tier",
                free_trial_remaining_time=timedelta(days=1),
                extensions={},
            )
        }
    }


def mock_defender_get_auto_provisioning_settings(_):
    return {
        AZURE_SUBSCRIPTION_ID: {
            "default": AutoProvisioningSetting(
                resource_id="/subscriptions/resource_id",
                resource_name="default",
                resource_type="Microsoft.Security/autoProvisioningSettings",
                auto_provision="On",
            )
        }
    }


def mock_defender_get_assessments(_):
    return {
        AZURE_SUBSCRIPTION_ID: {
            "default": Assesment(
                resource_id="/subscriptions/resource_id",
                resource_name="default",
                status="Healthy",
            )
        }
    }


def mock_defender_get_security_contacts(*_args, **_kwargs):
    from prowler.providers.azure.services.defender.defender_service import (
        NotificationsByRole,
    )

    return {
        AZURE_SUBSCRIPTION_ID: {
            "/subscriptions/resource_id": SecurityContactConfiguration(
                id="/subscriptions/resource_id",
                name="default",
                enabled=True,
                emails=["user@user.com", "test@test.es"],
                phone="666666666",
                notifications_by_role=NotificationsByRole(
                    state=True, roles=["Owner", "Contributor"]
                ),
                alert_minimal_severity="High",
                attack_path_minimal_risk_level=None,
            )
        }
    }


def mock_defender_get_settings(_):
    return {
        AZURE_SUBSCRIPTION_ID: {
            "MCAS": Setting(
                resource_id="/subscriptions/resource_id",
                resource_name="MCAS",
                resource_type="Microsoft.Security/locations/settings",
                kind="DataExportSettings",
                enabled=True,
            )
        }
    }


def mock_defender_get_iot_security_solutions(_):
    return {
        AZURE_SUBSCRIPTION_ID: {
            "/subscriptions/resource_id": IoTSecuritySolution(
                resource_id="/subscriptions/resource_id",
                name="iot_sec_solution",
                status="Enabled",
            )
        }
    }


def mock_defender_get_jit_policies(_):
    return {
        AZURE_SUBSCRIPTION_ID: {
            "policy-1": JITPolicy(
                id="policy-1",
                name="JITPolicy1",
                location="eastus",
                vm_ids=["vm-1", "vm-2"],
            )
        }
    }


@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_pricings",
    new=mock_defender_get_pricings,
)
@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_auto_provisioning_settings",
    new=mock_defender_get_auto_provisioning_settings,
)
@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_assessments",
    new=mock_defender_get_assessments,
)
@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_settings",
    new=mock_defender_get_settings,
)
@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_security_contacts",
    new=mock_defender_get_security_contacts,
)
@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_iot_security_solutions",
    new=mock_defender_get_iot_security_solutions,
)
@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_jit_policies",
    new=mock_defender_get_jit_policies,
)
class Test_Defender_Service:
    def test_get_client(self):
        defender = Defender(set_mocked_azure_provider())
        assert (
            defender.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "SecurityCenter"
        )

    def test__get_subscriptions__(self):
        defender = Defender(set_mocked_azure_provider())
        defender = Defender(set_mocked_azure_provider())
        assert defender.subscriptions.__class__.__name__ == "dict"

    def test_get_pricings(self):
        defender = Defender(set_mocked_azure_provider())
        assert len(defender.pricings) == 1
        assert (
            defender.pricings[AZURE_SUBSCRIPTION_ID]["Standard"].resource_id
            == "resource_id"
        )
        assert (
            defender.pricings[AZURE_SUBSCRIPTION_ID]["Standard"].resource_name
            == "resource_name"
        )
        assert (
            defender.pricings[AZURE_SUBSCRIPTION_ID]["Standard"].pricing_tier
            == "pricing_tier"
        )
        assert defender.pricings[AZURE_SUBSCRIPTION_ID][
            "Standard"
        ].free_trial_remaining_time == timedelta(days=1)
        assert defender.pricings[AZURE_SUBSCRIPTION_ID]["Standard"].extensions == {}

    def test_get_auto_provisioning_settings(self):
        defender = Defender(set_mocked_azure_provider())
        assert len(defender.auto_provisioning_settings) == 1
        assert (
            defender.auto_provisioning_settings[AZURE_SUBSCRIPTION_ID][
                "default"
            ].resource_id
            == "/subscriptions/resource_id"
        )
        assert (
            defender.auto_provisioning_settings[AZURE_SUBSCRIPTION_ID][
                "default"
            ].resource_name
            == "default"
        )
        assert (
            defender.auto_provisioning_settings[AZURE_SUBSCRIPTION_ID][
                "default"
            ].resource_type
            == "Microsoft.Security/autoProvisioningSettings"
        )
        assert (
            defender.auto_provisioning_settings[AZURE_SUBSCRIPTION_ID][
                "default"
            ].auto_provision
            == "On"
        )

    def test_get_assessments(self):
        defender = Defender(set_mocked_azure_provider())
        assert len(defender.assessments) == 1
        assert (
            defender.assessments[AZURE_SUBSCRIPTION_ID]["default"].resource_id
            == "/subscriptions/resource_id"
        )
        assert (
            defender.assessments[AZURE_SUBSCRIPTION_ID]["default"].resource_name
            == "default"
        )
        assert (
            defender.assessments[AZURE_SUBSCRIPTION_ID]["default"].status == "Healthy"
        )

    def test_get_settings(self):
        defender = Defender(set_mocked_azure_provider())
        assert len(defender.settings) == 1
        assert (
            defender.settings[AZURE_SUBSCRIPTION_ID]["MCAS"].resource_id
            == "/subscriptions/resource_id"
        )
        assert (
            defender.settings[AZURE_SUBSCRIPTION_ID]["MCAS"].resource_type
            == "Microsoft.Security/locations/settings"
        )
        assert (
            defender.settings[AZURE_SUBSCRIPTION_ID]["MCAS"].kind
            == "DataExportSettings"
        )
        assert defender.settings[AZURE_SUBSCRIPTION_ID]["MCAS"].enabled

    def test_get_security_contacts(self):
        defender = Defender(set_mocked_azure_provider())
        assert len(defender.security_contact_configurations) == 1
        contact = defender.security_contact_configurations[AZURE_SUBSCRIPTION_ID][
            "/subscriptions/resource_id"
        ]
        assert contact.id == "/subscriptions/resource_id"
        assert contact.name == "default"
        assert contact.emails == ["user@user.com", "test@test.es"]
        assert contact.phone == "666666666"
        assert contact.alert_minimal_severity == "High"
        assert contact.notifications_by_role.state is True
        assert contact.notifications_by_role.roles == ["Owner", "Contributor"]

    def test_get_iot_security_solutions(self):
        defender = Defender(set_mocked_azure_provider())
        assert len(defender.iot_security_solutions) == 1
        assert (
            defender.iot_security_solutions[AZURE_SUBSCRIPTION_ID][
                "/subscriptions/resource_id"
            ].resource_id
            == "/subscriptions/resource_id"
        )
        assert (
            defender.iot_security_solutions[AZURE_SUBSCRIPTION_ID][
                "/subscriptions/resource_id"
            ].name
            == "iot_sec_solution"
        )
        assert (
            defender.iot_security_solutions[AZURE_SUBSCRIPTION_ID][
                "/subscriptions/resource_id"
            ].status
            == "Enabled"
        )

    def test_get_jit_policies(self):
        defender = Defender(set_mocked_azure_provider())
        assert AZURE_SUBSCRIPTION_ID in defender.jit_policies
        assert "policy-1" in defender.jit_policies[AZURE_SUBSCRIPTION_ID]
        policy1 = defender.jit_policies[AZURE_SUBSCRIPTION_ID]["policy-1"]
        assert policy1.id == "policy-1"
        assert policy1.name == "JITPolicy1"
        assert policy1.location == "eastus"
        assert set(policy1.vm_ids) == {"vm-1", "vm-2"}


def mock_defender_get_assessments_with_none(_):
    """Mock Defender assessments with None and valid statuses"""
    return {
        AZURE_SUBSCRIPTION_ID: {
            "Assessment None": Assesment(
                resource_id="/subscriptions/test/assessment1",
                resource_name="assessment-none",
                status=None,  # None status
            ),
            "Assessment Healthy": Assesment(
                resource_id="/subscriptions/test/assessment2",
                resource_name="assessment-healthy",
                status="Healthy",
            ),
            "Assessment Unhealthy": Assesment(
                resource_id="/subscriptions/test/assessment3",
                resource_name="assessment-unhealthy",
                status="Unhealthy",
            ),
        }
    }


@patch(
    "prowler.providers.azure.services.defender.defender_service.Defender._get_assessments",
    new=mock_defender_get_assessments_with_none,
)
class Test_Defender_Service_Assessments_None_Handling:
    """Test Defender service handling of None values in assessments"""

    def test_assessment_with_none_status(self):
        """Test that Defender handles assessments with None status gracefully"""
        defender = Defender(set_mocked_azure_provider())

        # Check assessment with None status
        assessment = defender.assessments[AZURE_SUBSCRIPTION_ID]["Assessment None"]
        assert assessment.resource_id == "/subscriptions/test/assessment1"
        assert assessment.resource_name == "assessment-none"
        assert assessment.status is None

    def test_assessment_with_valid_status(self):
        """Test that Defender handles assessments with valid status"""
        defender = Defender(set_mocked_azure_provider())

        # Check assessment with Healthy status
        assessment = defender.assessments[AZURE_SUBSCRIPTION_ID]["Assessment Healthy"]
        assert assessment.resource_id == "/subscriptions/test/assessment2"
        assert assessment.resource_name == "assessment-healthy"
        assert assessment.status == "Healthy"

    def test_assessment_with_multiple_mixed_statuses(self):
        """Test that Defender handles mix of None and valid statuses"""
        defender = Defender(set_mocked_azure_provider())

        # Should have all 3 assessments
        assert len(defender.assessments[AZURE_SUBSCRIPTION_ID]) == 3

        # Check None status
        assessment_none = defender.assessments[AZURE_SUBSCRIPTION_ID]["Assessment None"]
        assert assessment_none.status is None

        # Check Healthy status
        assessment_healthy = defender.assessments[AZURE_SUBSCRIPTION_ID][
            "Assessment Healthy"
        ]
        assert assessment_healthy.status == "Healthy"

        # Check Unhealthy status
        assessment_unhealthy = defender.assessments[AZURE_SUBSCRIPTION_ID][
            "Assessment Unhealthy"
        ]
        assert assessment_unhealthy.status == "Unhealthy"


DEFENDER_INIT_PATCHES = [
    "prowler.providers.azure.services.defender.defender_service.Defender._get_pricings",
    "prowler.providers.azure.services.defender.defender_service.Defender._get_auto_provisioning_settings",
    "prowler.providers.azure.services.defender.defender_service.Defender._get_assessments",
    "prowler.providers.azure.services.defender.defender_service.Defender._get_settings",
    "prowler.providers.azure.services.defender.defender_service.Defender._get_security_contacts",
    "prowler.providers.azure.services.defender.defender_service.Defender._get_iot_security_solutions",
    "prowler.providers.azure.services.defender.defender_service.Defender._get_jit_policies",
]


class Test_Defender_get_iot_security_solutions:
    def test_get_iot_security_solutions_no_resource_groups(self):
        mock_client = MagicMock()
        mock_client.iot_security_solution.list_by_subscription.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = None

        result = defender._get_iot_security_solutions()

        mock_client.iot_security_solution.list_by_subscription.assert_called_once()
        mock_client.iot_security_solution.list_by_resource_group.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_iot_security_solutions_with_resource_group(self):
        mock_client = MagicMock()
        mock_client.iot_security_solution.list_by_resource_group.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        result = defender._get_iot_security_solutions()

        mock_client.iot_security_solution.list_by_resource_group.assert_called_once_with(
            resource_group_name=RESOURCE_GROUP
        )
        mock_client.iot_security_solution.list_by_subscription.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_iot_security_solutions_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        result = defender._get_iot_security_solutions()

        mock_client.iot_security_solution.list_by_resource_group.assert_not_called()
        mock_client.iot_security_solution.list_by_subscription.assert_not_called()
        assert result[AZURE_SUBSCRIPTION_ID] == {}

    def test_get_iot_security_solutions_with_multiple_resource_groups(self):
        mock_client = MagicMock()
        mock_client.iot_security_solution.list_by_resource_group.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: RESOURCE_GROUP_LIST}

        result = defender._get_iot_security_solutions()

        assert mock_client.iot_security_solution.list_by_resource_group.call_count == 2
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_iot_security_solutions_with_mixed_case_resource_group(self):
        mock_client = MagicMock()
        mock_client.iot_security_solution.list_by_resource_group.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: ["RG"]}

        defender._get_iot_security_solutions()

        mock_client.iot_security_solution.list_by_resource_group.assert_called_once_with(
            resource_group_name="RG"
        )


class Test_Defender_get_jit_policies:
    def test_get_jit_policies_no_resource_groups(self):
        mock_client = MagicMock()
        mock_client.jit_network_access_policies.list.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = None

        result = defender._get_jit_policies()

        mock_client.jit_network_access_policies.list.assert_called_once()
        mock_client.jit_network_access_policies.list_by_resource_group.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_jit_policies_with_resource_group(self):
        mock_client = MagicMock()
        mock_client.jit_network_access_policies.list_by_resource_group.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        result = defender._get_jit_policies()

        mock_client.jit_network_access_policies.list_by_resource_group.assert_called_once_with(
            resource_group_name=RESOURCE_GROUP
        )
        mock_client.jit_network_access_policies.list.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_jit_policies_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        result = defender._get_jit_policies()

        mock_client.jit_network_access_policies.list_by_resource_group.assert_not_called()
        mock_client.jit_network_access_policies.list.assert_not_called()
        assert result[AZURE_SUBSCRIPTION_ID] == {}

    def test_get_jit_policies_with_multiple_resource_groups(self):
        mock_client = MagicMock()
        mock_client.jit_network_access_policies.list_by_resource_group.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: RESOURCE_GROUP_LIST}

        result = defender._get_jit_policies()

        assert (
            mock_client.jit_network_access_policies.list_by_resource_group.call_count
            == 2
        )
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_jit_policies_with_mixed_case_resource_group(self):
        mock_client = MagicMock()
        mock_client.jit_network_access_policies.list_by_resource_group.return_value = []

        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            defender = Defender(set_mocked_azure_provider())

        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        defender.resource_groups = {AZURE_SUBSCRIPTION_ID: ["RG"]}

        defender._get_jit_policies()

        mock_client.jit_network_access_policies.list_by_resource_group.assert_called_once_with(
            resource_group_name="RG"
        )


def security_contacts_call(
    base_url="https://management.azure.com", subscription_id=AZURE_SUBSCRIPTION_ID
):
    """Expected `requests.get` call for the given subscription."""
    return call(
        f"{base_url}/subscriptions/{subscription_id}/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview",
        headers={
            "Authorization": "Bearer token",
            "Content-Type": "application/json",
        },
        timeout=30,
    )


US_GOV_REGION_CONFIG = AzureRegionConfig(
    name="AzureUSGovernment",
    base_url="https://management.usgovcloudapi.net",
    credential_scopes=["https://management.usgovcloudapi.net/.default"],
)


class Test_Defender_get_security_contacts_sovereign_cloud:
    def _defender(self, provider):
        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            return Defender(provider)

    def test_init_requests_token_for_cloud_scope(self):
        provider = set_mocked_azure_provider(azure_region_config=US_GOV_REGION_CONFIG)

        self._defender(provider)

        provider.session.get_token.assert_called_once_with(
            "https://management.usgovcloudapi.net/.default"
        )

    def test_get_security_contacts_uses_cloud_management_host(self):
        provider = set_mocked_azure_provider(azure_region_config=US_GOV_REGION_CONFIG)
        defender = self._defender(provider)

        response = MagicMock()
        response.json.return_value = {"value": []}
        with patch(
            "prowler.providers.azure.services.defender.defender_service.requests.get",
            return_value=response,
        ) as mock_get:
            result = defender._get_security_contacts(token="token")

        assert result == {AZURE_SUBSCRIPTION_ID: {}}
        assert mock_get.call_args_list == [
            security_contacts_call("https://management.usgovcloudapi.net")
        ]
        url = mock_get.call_args.args[0]
        assert url.startswith(
            f"https://management.usgovcloudapi.net/subscriptions/{AZURE_SUBSCRIPTION_ID}/"
        )
        assert "management.azure.com" not in url
        assert mock_get.call_args.kwargs["timeout"] == 30


GET_PATH = "prowler.providers.azure.services.defender.defender_service.requests.get"
SLEEP_PATH = "prowler.providers.azure.services.defender.defender_service.time.sleep"


class Test_Defender_get_security_contacts_retry:
    def _defender(self):
        with (
            patch(DEFENDER_INIT_PATCHES[0], return_value={}),
            patch(DEFENDER_INIT_PATCHES[1], return_value={}),
            patch(DEFENDER_INIT_PATCHES[2], return_value={}),
            patch(DEFENDER_INIT_PATCHES[3], return_value={}),
            patch(DEFENDER_INIT_PATCHES[4], return_value={}),
            patch(DEFENDER_INIT_PATCHES[5], return_value={}),
            patch(DEFENDER_INIT_PATCHES[6], return_value={}),
        ):
            return Defender(set_mocked_azure_provider())

    def test_timeout_then_success_is_retried(self):
        defender = self._defender()
        response = MagicMock()
        response.json.return_value = {
            "value": [
                {
                    "id": "/contact/1",
                    "name": "default",
                    "properties": {"isEnabled": True, "emails": "a@a.com"},
                }
            ]
        }
        with (
            patch(
                GET_PATH, side_effect=[requests.exceptions.Timeout(), response]
            ) as mock_get,
            patch(SLEEP_PATH) as mock_sleep,
        ):
            result = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [security_contacts_call()] * 2
        mock_sleep.assert_called_once_with(1)
        assert result[AZURE_SUBSCRIPTION_ID]["default"].emails == ["a@a.com"]
        assert defender.security_contacts_lookup_failed_subscriptions == set()

    def test_timeout_on_every_attempt_marks_subscription_unavailable(self):
        defender = self._defender()
        with (
            patch(GET_PATH, side_effect=requests.exceptions.Timeout()) as mock_get,
            patch(SLEEP_PATH) as mock_sleep,
        ):
            result = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [security_contacts_call()] * 3
        assert mock_sleep.call_args_list == [call(1), call(2)]
        assert AZURE_SUBSCRIPTION_ID not in result
        assert defender.security_contacts_lookup_failed_subscriptions == {
            AZURE_SUBSCRIPTION_ID
        }

    def test_connection_error_on_every_attempt_marks_subscription_unavailable(self):
        defender = self._defender()
        with (
            patch(
                GET_PATH, side_effect=requests.exceptions.ConnectionError()
            ) as mock_get,
            patch(SLEEP_PATH) as mock_sleep,
        ):
            result = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [security_contacts_call()] * 3
        assert mock_sleep.call_args_list == [call(1), call(2)]
        assert AZURE_SUBSCRIPTION_ID not in result
        assert defender.security_contacts_lookup_failed_subscriptions == {
            AZURE_SUBSCRIPTION_ID
        }

    def test_failed_subscription_does_not_affect_the_next_one(self):
        defender = self._defender()
        defender.subscriptions = {"sub-failed": "Failed", "sub-ok": "OK"}
        response = MagicMock()
        response.json.return_value = {
            "value": [
                {
                    "id": "/contact/1",
                    "name": "default",
                    "properties": {"isEnabled": True, "emails": "a@a.com"},
                }
            ]
        }
        with (
            patch(
                GET_PATH, side_effect=[requests.exceptions.Timeout()] * 3 + [response]
            ) as mock_get,
            patch(SLEEP_PATH) as mock_sleep,
        ):
            result = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [
            security_contacts_call(subscription_id="sub-failed")
        ] * 3 + [security_contacts_call(subscription_id="sub-ok")]
        assert mock_sleep.call_args_list == [call(1), call(2)]
        assert set(result) == {"sub-ok"}
        assert result["sub-ok"]["default"].emails == ["a@a.com"]
        assert defender.security_contacts_lookup_failed_subscriptions == {"sub-failed"}

    def test_successful_recollection_clears_failed_subscription(self):
        defender = self._defender()
        response = MagicMock()
        response.json.return_value = {"value": []}
        with (
            patch(
                GET_PATH, side_effect=[requests.exceptions.Timeout()] * 3 + [response]
            ) as mock_get,
            patch(SLEEP_PATH),
        ):
            first = defender._get_security_contacts(token="token")
            failed_after_first = set(
                defender.security_contacts_lookup_failed_subscriptions
            )
            second = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [security_contacts_call()] * 4
        assert first == {}
        assert failed_after_first == {AZURE_SUBSCRIPTION_ID}
        assert second == {AZURE_SUBSCRIPTION_ID: {}}
        assert defender.security_contacts_lookup_failed_subscriptions == set()

    def test_no_contacts_configured_is_not_unavailable(self):
        defender = self._defender()
        response = MagicMock()
        response.json.return_value = {"value": []}
        with patch(GET_PATH, return_value=response) as mock_get:
            result = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [security_contacts_call()]
        assert result == {AZURE_SUBSCRIPTION_ID: {}}
        assert defender.security_contacts_lookup_failed_subscriptions == set()

    def test_http_error_is_not_retried_and_marks_unavailable(self):
        defender = self._defender()
        response = MagicMock()
        response.raise_for_status.side_effect = requests.exceptions.HTTPError("403")
        with (
            patch(GET_PATH, return_value=response) as mock_get,
            patch(SLEEP_PATH) as mock_sleep,
        ):
            result = defender._get_security_contacts(token="token")

        assert mock_get.call_args_list == [security_contacts_call()]
        mock_sleep.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID not in result
        assert defender.security_contacts_lookup_failed_subscriptions == {
            AZURE_SUBSCRIPTION_ID
        }


class Test_Defender_get_assessments_multiple_resources:
    @pytest.mark.parametrize(
        "statuses, expected_status, expected_id",
        [
            (["Unhealthy", "Healthy", "NotApplicable"], "Unhealthy", "vm-0"),
            (["Healthy", "Unhealthy", "Healthy"], "Unhealthy", "vm-1"),
            (["NotApplicable", "Healthy", "NotApplicable"], "Healthy", "vm-1"),
            (["NotApplicable", "NotApplicable"], "NotApplicable", "vm-0"),
        ],
    )
    def test_get_assessments_keeps_least_favorable_status(
        self, statuses, expected_status, expected_id
    ):
        display_name = "Machines should have a vulnerability assessment solution"
        mock_client = MagicMock()
        mock_client.assessments.list.return_value = []
        for index, status in enumerate(statuses):
            assessment = MagicMock(id=f"vm-{index}", display_name=display_name)
            assessment.name = "assessment"
            assessment.status.code = status
            mock_client.assessments.list.return_value.append(assessment)

        defender = object.__new__(Defender)
        defender.clients = {AZURE_SUBSCRIPTION_ID: mock_client}

        assessment = defender._get_assessments()[AZURE_SUBSCRIPTION_ID][display_name]

        assert assessment.status == expected_status
        assert assessment.resource_id == expected_id
