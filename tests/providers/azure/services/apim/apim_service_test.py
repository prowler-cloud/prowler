from datetime import timedelta
from unittest import TestCase, mock
from unittest.mock import MagicMock, patch

import pytest
from azure.mgmt.loganalytics.models import Workspace
from azure.mgmt.monitor.models import DiagnosticSettingsResource
from azure.monitor.query import LogsQueryResult

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    RESOURCE_GROUP,
    RESOURCE_GROUP_LIST,
    set_mocked_azure_provider,
)

# Define constants for reusable mock data
APIM_INSTANCE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/rg/providers/Microsoft.ApiManagement/service/apim1"
APIM_INSTANCE_NAME = "apim1"
LOCATION = "West US"
WORKSPACE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourcegroups/rg/providers/microsoft.operationalinsights/workspaces/loganalytics"
WORKSPACE_CUSTOMER_ID = "12345678-1234-1234-1234-1234567890ab"


def mock_apim_get_instances(_):
    """Mock function to replace APIM._get_instances."""
    from prowler.providers.azure.services.apim.apim_service import APIMInstance

    return {
        AZURE_SUBSCRIPTION_ID: [
            APIMInstance(
                id=APIM_INSTANCE_ID,
                name=APIM_INSTANCE_NAME,
                location=LOCATION,
                log_analytics_workspace_id=WORKSPACE_ID,
            )
        ]
    }


class Test_APIM_Service(TestCase):
    def test_get_client(self):
        """Test that the APIM service client is created correctly."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())
            self.assertEqual(
                apim.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__,
                "ApiManagementClient",
            )

    def test_get_subscriptions(self):
        """Test that subscriptions are retrieved correctly."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())
            self.assertEqual(apim.subscriptions.__class__.__name__, "dict")

    def test_get_instances(self):
        """Test that APIM instances are retrieved and parsed correctly."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                new=mock_apim_get_instances,
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())
            self.assertEqual(len(apim.instances), 1)
            self.assertEqual(len(apim.instances[AZURE_SUBSCRIPTION_ID]), 1)
            instance = apim.instances[AZURE_SUBSCRIPTION_ID][0]
            self.assertEqual(instance.id, APIM_INSTANCE_ID)
            self.assertEqual(instance.name, APIM_INSTANCE_NAME)
            self.assertEqual(instance.location, LOCATION)
            self.assertEqual(instance.log_analytics_workspace_id, WORKSPACE_ID)

    def test_get_log_analytics_workspace_id_success(self):
        """Test retrieving a Log Analytics workspace ID successfully."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock_provider,
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with (
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                    return_value={},
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.monitor_client"
                ) as mock_monitor_client,
            ):
                apim = APIM(set_mocked_azure_provider())
                mock_log_setting = mock.MagicMock(enabled=True, category="GatewayLogs")
                mock_setting = DiagnosticSettingsResource(
                    workspace_id=WORKSPACE_ID, logs=[mock_log_setting]
                )
                mock_monitor_client.diagnostic_settings_with_uri.return_value = [
                    mock_setting
                ]
                workspace_id = apim._get_log_analytics_workspace_id(
                    APIM_INSTANCE_ID, AZURE_SUBSCRIPTION_ID
                )
                self.assertEqual(workspace_id, WORKSPACE_ID)

    def test_get_log_analytics_workspace_id_not_enabled(self):
        """Test that no workspace ID is returned if GatewayLogs are not enabled."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock_provider,
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with (
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                    return_value={},
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.monitor_client"
                ) as mock_monitor_client,
            ):
                apim = APIM(set_mocked_azure_provider())
                mock_log_setting = mock.MagicMock(enabled=False, category="GatewayLogs")
                mock_setting = DiagnosticSettingsResource(
                    workspace_id=WORKSPACE_ID, logs=[mock_log_setting]
                )
                mock_monitor_client.diagnostic_settings_with_uri.return_value = [
                    mock_setting
                ]
                workspace_id = apim._get_log_analytics_workspace_id(
                    APIM_INSTANCE_ID, AZURE_SUBSCRIPTION_ID
                )
                self.assertIsNone(workspace_id)

    def test_get_workspace_customer_id_success(self):
        """Test retrieving a workspace customer ID successfully."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock_provider,
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with (
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                    return_value={},
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.loganalytics_client"
                ) as mock_loganalytics_client,
            ):
                apim = APIM(set_mocked_azure_provider())
                mock_workspace = Workspace(location=LOCATION)
                # Set customer_id after creation since it's readonly
                mock_workspace.customer_id = WORKSPACE_CUSTOMER_ID

                # Properly mock the nested client structure
                mock_client = mock.MagicMock()
                mock_client.subscriptions = {
                    AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
                }
                mock_workspaces = mock.MagicMock()
                mock_workspaces.get.return_value = mock_workspace
                mock_client.workspaces = mock_workspaces
                mock_loganalytics_client.clients = {AZURE_SUBSCRIPTION_ID: mock_client}

                customer_id = apim._get_workspace_customer_id(
                    AZURE_SUBSCRIPTION_ID, WORKSPACE_ID
                )
                self.assertEqual(customer_id, WORKSPACE_CUSTOMER_ID)

    def test_query_logs_success(self):
        """Test querying logs successfully."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock_provider,
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with (
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                    return_value={},
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.logsquery_client"
                ) as mock_logsquery_client,
            ):
                apim = APIM(set_mocked_azure_provider())
                # Create a mock table with the expected structure for LogsQueryLogEntry
                mock_table = mock.MagicMock()
                mock_table.columns = [
                    "TimeGenerated",
                    "OperationId",
                    "CallerIpAddress",
                    "CorrelationId",
                ]
                from datetime import datetime

                mock_table.rows = [
                    [
                        datetime.fromisoformat("2024-01-01T10:00:00+00:00"),
                        "test-operation",
                        "192.168.1.100",
                        "test-correlation",
                    ]
                ]

                mock_response = LogsQueryResult(tables=[mock_table], status="Success")

                # Properly mock the nested client structure
                mock_client = mock.MagicMock()
                mock_client.subscriptions = {
                    AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
                }
                mock_client.query_workspace.return_value = mock_response
                mock_logsquery_client.clients = {AZURE_SUBSCRIPTION_ID: mock_client}

                result = apim.query_logs(
                    AZURE_SUBSCRIPTION_ID,
                    "query",
                    timedelta(minutes=60),
                    WORKSPACE_CUSTOMER_ID,
                )
                self.assertEqual(len(result), 1)
                # The result should be LogsQueryLogEntry objects
                from datetime import datetime

                self.assertEqual(
                    result[0].time_generated,
                    datetime.fromisoformat("2024-01-01T10:00:00+00:00"),
                )
                self.assertEqual(result[0].operation_id, "test-operation")
                self.assertEqual(result[0].caller_ip_address, "192.168.1.100")
                self.assertEqual(result[0].correlation_id, "test-correlation")

    def test_get_llm_operations_logs_no_workspace_id(self):
        """Test getting logs when the APIM instance has no workspace configured."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock_provider,
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ):
                apim = APIM(set_mocked_azure_provider())
                instance = mock.MagicMock(
                    log_analytics_workspace_id=None, name="test-apim"
                )
                result = apim.get_llm_operations_logs(AZURE_SUBSCRIPTION_ID, instance)
                self.assertEqual(result, [])

    def test_get_llm_operations_logs_success(self):
        """Test the successful retrieval of LLM operation logs."""
        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock_provider,
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with (
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                    new=mock_apim_get_instances,
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM.query_logs",
                    return_value=[{"log": "data"}],
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_workspace_customer_id",
                    return_value=WORKSPACE_CUSTOMER_ID,
                ),
            ):
                apim = APIM(set_mocked_azure_provider())
                instance = apim.instances[AZURE_SUBSCRIPTION_ID][0]
                result = apim.get_llm_operations_logs(AZURE_SUBSCRIPTION_ID, instance)
                self.assertEqual(result, [{"log": "data"}])

    def test_get_llm_operations_logs_unread(self):
        """Logs that cannot be read are None, not an empty list."""
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock.MagicMock(),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            with (
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                    new=mock_apim_get_instances,
                ),
                patch(
                    "prowler.providers.azure.services.apim.apim_service.logsquery_client"
                ) as logsquery_client,
                patch(
                    "prowler.providers.azure.services.apim.apim_service.APIM._get_workspace_customer_id",
                    side_effect=[None, WORKSPACE_CUSTOMER_ID],
                ),
            ):
                client = mock.MagicMock()
                client.query_workspace.side_effect = Exception("403 Forbidden")
                logsquery_client.clients = {AZURE_SUBSCRIPTION_ID: client}
                apim = APIM(set_mocked_azure_provider())
                instance = apim.instances[AZURE_SUBSCRIPTION_ID][0]

                # The workspace first, and then the query, cannot be read
                for _ in range(2):
                    self.assertIsNone(
                        apim.get_llm_operations_logs(AZURE_SUBSCRIPTION_ID, instance)
                    )
                client.query_workspace.assert_called_once()

    def test_get_instances_unread(self):
        """Subscriptions whose instances or diagnostic settings cannot be read are kept."""
        with patch(
            "prowler.providers.azure.azure_provider.Provider.get_global_provider",
            return_value=mock.MagicMock(),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            instance = mock.MagicMock(id=APIM_INSTANCE_ID, location=LOCATION)
            instance.name = APIM_INSTANCE_NAME
            error = Exception("403 Forbidden")

            for instances, settings, unread, number_of_instances in (
                ([[instance]], [[]], set(), 1),
                ([[instance]], error, {AZURE_SUBSCRIPTION_ID}, 1),
                (error, [[]], {AZURE_SUBSCRIPTION_ID}, 0),
            ):
                with (
                    self.subTest(
                        number_of_instances=number_of_instances, unread=len(unread)
                    ),
                    patch(
                        "prowler.providers.azure.services.apim.apim_service.APIM.list_with_rg_scope",
                        side_effect=instances,
                    ),
                    patch(
                        "prowler.providers.azure.services.apim.apim_service.monitor_client"
                    ) as monitor_client,
                ):
                    monitor_client.diagnostic_settings_with_uri.side_effect = settings
                    apim = APIM(set_mocked_azure_provider())

                    self.assertEqual(apim.unread_subscriptions, unread)
                    self.assertEqual(
                        len(apim.instances[AZURE_SUBSCRIPTION_ID]), number_of_instances
                    )
                    if instances is not error:
                        self.assertTrue(
                            monitor_client.diagnostic_settings_with_uri.call_args.kwargs[
                                "raise_errors"
                            ]
                        )


class Test_APIM_get_instances:
    def test_get_instances_no_resource_groups(self):
        mock_instance = MagicMock()
        mock_instance.id = APIM_INSTANCE_ID
        mock_instance.name = APIM_INSTANCE_NAME
        mock_instance.location = LOCATION

        mock_client = MagicMock()
        mock_client.api_management_service.list.return_value = [mock_instance]

        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())

        apim.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        apim.resource_groups = None

        with patch.object(apim, "_get_log_analytics_workspace_id", return_value=None):
            result = apim._get_instances()

        mock_client.api_management_service.list.assert_called_once()
        mock_client.api_management_service.list_by_resource_group.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result
        assert len(result[AZURE_SUBSCRIPTION_ID]) == 1
        assert result[AZURE_SUBSCRIPTION_ID][0].id == APIM_INSTANCE_ID

    def test_get_instances_with_resource_group(self):
        mock_instance = MagicMock()
        mock_instance.id = APIM_INSTANCE_ID
        mock_instance.name = APIM_INSTANCE_NAME
        mock_instance.location = LOCATION

        mock_client = MagicMock()
        mock_client.api_management_service.list_by_resource_group.return_value = [
            mock_instance
        ]

        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())

        apim.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        apim.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        with patch.object(apim, "_get_log_analytics_workspace_id", return_value=None):
            result = apim._get_instances()

        mock_client.api_management_service.list_by_resource_group.assert_called_once_with(
            resource_group_name=RESOURCE_GROUP
        )
        mock_client.api_management_service.list.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result
        assert len(result[AZURE_SUBSCRIPTION_ID]) == 1
        assert result[AZURE_SUBSCRIPTION_ID][0].name == APIM_INSTANCE_NAME

    def test_get_instances_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()

        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())

        apim.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        apim.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        result = apim._get_instances()

        mock_client.api_management_service.list_by_resource_group.assert_not_called()
        mock_client.api_management_service.list.assert_not_called()
        assert result[AZURE_SUBSCRIPTION_ID] == []

    def test_get_instances_with_multiple_resource_groups(self):
        mock_client = MagicMock()

        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())

        apim.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        apim.resource_groups = {AZURE_SUBSCRIPTION_ID: RESOURCE_GROUP_LIST}

        with patch.object(apim, "_get_log_analytics_workspace_id", return_value=None):
            result = apim._get_instances()

        assert mock_client.api_management_service.list_by_resource_group.call_count == 2
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_instances_with_unread_resource_group(self):
        """A resource group that cannot be listed makes the subscription unread."""
        mock_instance = MagicMock(id=APIM_INSTANCE_ID, location=LOCATION)
        mock_instance.name = APIM_INSTANCE_NAME
        mock_client = MagicMock()
        mock_client.api_management_service.list_by_resource_group.side_effect = [
            Exception("403 Forbidden"),
            [mock_instance],
        ]

        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock.MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())

        apim.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        apim.resource_groups = {AZURE_SUBSCRIPTION_ID: RESOURCE_GROUP_LIST}

        with patch.object(apim, "_get_log_analytics_workspace_id", return_value=None):
            result = apim._get_instances()

        assert mock_client.api_management_service.list_by_resource_group.call_count == 2
        # The instances of the readable resource group are kept
        assert [instance.id for instance in result[AZURE_SUBSCRIPTION_ID]] == [
            APIM_INSTANCE_ID
        ]
        assert apim.unread_subscriptions == {AZURE_SUBSCRIPTION_ID}

    def test_get_instances_with_mixed_case_resource_group(self):
        mock_client = MagicMock()

        mock_provider = mock.MagicMock()
        mock_provider.identity = mock.MagicMock()
        with (
            patch(
                "prowler.providers.azure.azure_provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.apim.apim_service.APIM._get_instances",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.apim.apim_service import APIM

            apim = APIM(set_mocked_azure_provider())

        apim.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        apim.resource_groups = {AZURE_SUBSCRIPTION_ID: ["RG"]}

        with patch.object(apim, "_get_log_analytics_workspace_id", return_value=None):
            apim._get_instances()

        mock_client.api_management_service.list_by_resource_group.assert_called_once_with(
            resource_group_name="RG"
        )


@pytest.mark.parametrize(
    "category, category_group, enabled, workspace_id, expected",
    [
        (None, "allLogs", True, WORKSPACE_ID, WORKSPACE_ID),
        (None, "allLogs", False, WORKSPACE_ID, None),
        (None, "audit", True, WORKSPACE_ID, None),
        ("GatewayLogs", None, True, WORKSPACE_ID, WORKSPACE_ID),
        ("GatewayLogs", None, False, WORKSPACE_ID, None),
        ("WebSocketConnectionLogs", None, True, WORKSPACE_ID, None),
        (None, "allLogs", True, None, None),
    ],
    ids=[
        "alllogs-enabled",
        "alllogs-disabled",
        "unrelated-category-group",
        "gatewaylogs-enabled",
        "gatewaylogs-disabled",
        "unrelated-category",
        "missing-workspace",
    ],
)
def test_apim_workspace_diagnostic_categories(
    category, category_group, enabled, workspace_id, expected
):
    """Resolve gateway log workspaces from Azure diagnostic category settings."""
    provider = set_mocked_azure_provider()
    with patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=provider,
    ):
        from prowler.providers.azure.services.apim.apim_service import APIM
        from prowler.providers.azure.services.monitor.monitor_service import (
            DiagnosticSetting,
            LogSettings,
        )

        with (
            patch.object(APIM, "_get_instances", return_value={}),
            patch(
                "prowler.providers.azure.services.apim.apim_service.monitor_client"
            ) as monitor,
        ):
            apim = APIM(provider)
            sdk_setting = DiagnosticSettingsResource.deserialize(
                {
                    "properties": {
                        "workspaceId": workspace_id,
                        "logs": [
                            {
                                "category": category,
                                "categoryGroup": category_group,
                                "enabled": enabled,
                            }
                        ],
                    }
                }
            )
            # Match Monitor.diagnostic_settings_with_uri's collected model.
            monitor.diagnostic_settings_with_uri.return_value = [
                DiagnosticSetting(
                    id="diagnostic-setting",
                    name="diagnostic-setting",
                    storage_account_id=None,
                    storage_account_name=None,
                    workspace_id=sdk_setting.workspace_id,
                    logs=[
                        LogSettings(
                            category=log.category,
                            category_group=log.category_group,
                            enabled=log.enabled,
                        )
                        for log in sdk_setting.logs
                    ],
                )
            ]
            assert (
                apim._get_log_analytics_workspace_id(
                    APIM_INSTANCE_ID, AZURE_SUBSCRIPTION_ID
                )
                == expected
            )
