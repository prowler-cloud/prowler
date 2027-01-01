from multiprocessing import get_context
from unittest import mock
from unittest.mock import MagicMock, patch

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    RESOURCE_GROUP,
    RESOURCE_GROUP_LIST,
    set_mocked_azure_provider,
)

# TODO: we have to fix this test not to use MagicMock but set the KeyVault service while mocking the import ot the Monitor client
# from prowler.providers.azure.services.keyvault.keyvault_service import (
#     DiagnosticSetting,
#     Key,
#     KeyVault,
#     KeyVaultInfo,
#     Secret,
# )
# def mock_keyvault_get_key_vaults(_, __):
#     keyvault_info = KeyVaultInfo(
#         id="id",
#         name="name",
#         location="location",
#         resource_group="resource_group",
#         properties=None,
#         keys=[
#             Key(
#                 id="id",
#                 name="name",
#                 enabled=True,
#                 location="location",
#                 attributes=None,
#                 rotation_policy=None,
#             )
#         ],
#         secrets=[
#             Secret(
#                 id="id",
#                 name="name",
#                 enabled=True,
#                 location="location",
#                 attributes=None,
#             )
#         ],
#         monitor_diagnostic_settings=[
#             DiagnosticSetting(
#                 id="id",
#                 storage_account_id="storage_account_id",
#                 logs=[
#                     mock.MagicMock(
#                         categoty_group="audit", category="None", enabled=True
#                     ),
#                     mock.MagicMock(
#                         categoty_group="allLogs", category="None", enabled=False
#                     ),
#                 ],
#                 name="name",
#                 storage_account_name="storage_account_name",
#             )
#         ],
#     )
#     return {AZURE_SUBSCRIPTION_ID: [keyvault_info]}


# @patch(
#     "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
#     new=mock_keyvault_get_key_vaults,
# )
class Test_keyvault_service:
    def test_keyvault_service_(self):
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (  # KeyVault,
                DiagnosticSetting,
                Key,
                KeyVaultInfo,
                Secret,
            )

            # keyvault = KeyVault(set_mocked_azure_provider())
            keyvault = MagicMock()

            keyvault.key_vaults = {
                AZURE_SUBSCRIPTION_ID: [
                    KeyVaultInfo(
                        id="id",
                        name="name",
                        location="location",
                        resource_group="resource_group",
                        properties=None,
                        keys=[
                            Key(
                                id="id",
                                name="name",
                                enabled=True,
                                location="location",
                                attributes=None,
                                rotation_policy=None,
                            )
                        ],
                        secrets=[
                            Secret(
                                id="id",
                                name="name",
                                enabled=True,
                                location="location",
                                attributes=None,
                            )
                        ],
                        monitor_diagnostic_settings=[
                            DiagnosticSetting(
                                id="id",
                                storage_account_id="storage_account_id",
                                logs=[
                                    mock.MagicMock(
                                        categoty_group="audit",
                                        category="None",
                                        enabled=True,
                                    ),
                                    mock.MagicMock(
                                        categoty_group="allLogs",
                                        category="None",
                                        enabled=False,
                                    ),
                                ],
                                name="name",
                                storage_account_name="storage_account_name",
                            )
                        ],
                    )
                ]
            }

            # assert (
            #     keyvault.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            #     == "KeyVaultManagementClient"
            # )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].__class__.__name__
                == "KeyVaultInfo"
            )
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].id == "id"
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].name == "name"
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].location == "location"
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].resource_group
                == "resource_group"
            )
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].properties is None

            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].__class__.__name__
                == "Key"
            )
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].id == "id"
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].name == "name"
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].enabled is True
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].location
                == "location"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].attributes is None
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].keys[0].rotation_policy
                is None
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .secrets[0]
                .__class__.__name__
                == "Secret"
            )
            assert keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].secrets[0].id == "id"
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].secrets[0].name == "name"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].secrets[0].enabled is True
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].secrets[0].location
                == "location"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].secrets[0].attributes
                is None
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0].secrets[0].attributes
                is None
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .id
                == "id"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .storage_account_id
                == "storage_account_id"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .logs[0]
                .categoty_group
                == "audit"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .logs[0]
                .category
                == "None"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .logs[0]
                .enabled
                is True
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .logs[1]
                .categoty_group
                == "allLogs"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .logs[1]
                .category
                == "None"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .logs[1]
                .enabled
                is False
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .name
                == "name"
            )
            assert (
                keyvault.key_vaults[AZURE_SUBSCRIPTION_ID][0]
                .monitor_diagnostic_settings[0]
                .storage_account_name
                == "storage_account_name"
            )


class Test_KeyVault_get_key_vaults:
    def test_get_key_vaults_no_resource_groups(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_subscription.return_value = []

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        keyvault.resource_groups = None

        provider = set_mocked_azure_provider()
        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.monitor_client"
        ):
            result = keyvault._get_key_vaults(provider)

        mock_client.vaults.list_by_subscription.assert_called_once()
        mock_client.vaults.list_by_resource_group.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_key_vaults_with_resource_group(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_resource_group.return_value = []

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        keyvault.resource_groups = {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}

        provider = set_mocked_azure_provider()
        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.monitor_client"
        ):
            result = keyvault._get_key_vaults(provider)

        mock_client.vaults.list_by_resource_group.assert_called_once_with(
            resource_group_name=RESOURCE_GROUP
        )
        mock_client.vaults.list_by_subscription.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_key_vaults_empty_resource_group_for_subscription(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        keyvault.resource_groups = {AZURE_SUBSCRIPTION_ID: []}

        provider = set_mocked_azure_provider()
        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.monitor_client"
        ):
            result = keyvault._get_key_vaults(provider)

        mock_client.vaults.list_by_resource_group.assert_not_called()
        mock_client.vaults.list_by_subscription.assert_not_called()
        assert result[AZURE_SUBSCRIPTION_ID] == []

    def test_get_key_vaults_with_multiple_resource_groups(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_resource_group.return_value = []

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        keyvault.resource_groups = {AZURE_SUBSCRIPTION_ID: RESOURCE_GROUP_LIST}

        provider = set_mocked_azure_provider()
        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.monitor_client"
        ):
            result = keyvault._get_key_vaults(provider)

        assert mock_client.vaults.list_by_resource_group.call_count == len(
            RESOURCE_GROUP_LIST
        )
        mock_client.vaults.list_by_subscription.assert_not_called()
        assert AZURE_SUBSCRIPTION_ID in result

    def test_get_key_vaults_with_mixed_case_resource_group(self):
        mock_client = MagicMock()
        mock_client.vaults = MagicMock()
        mock_client.vaults.list_by_resource_group.return_value = []

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        keyvault.resource_groups = {AZURE_SUBSCRIPTION_ID: ["MyRG"]}

        provider = set_mocked_azure_provider()
        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.monitor_client"
        ):
            keyvault._get_key_vaults(provider)

        mock_client.vaults.list_by_resource_group.assert_called_once_with(
            resource_group_name="MyRG"
        )


class Test_KeyVault_get_keys:
    def test_get_keys_builds_key_client_from_vault_uri(self):
        mock_client = MagicMock()
        mock_client.keys.list.return_value = []

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        provider = set_mocked_azure_provider()
        vault_uri = "https://my-vault.vault.usgovcloudapi.net/"

        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.KeyClient"
        ) as mock_key_client_cls:
            mock_key_client_cls.return_value.list_properties_of_keys.return_value = []
            keys = keyvault._get_keys(
                AZURE_SUBSCRIPTION_ID, RESOURCE_GROUP, "my-vault", vault_uri, provider
            )

        assert keys == []
        mock_key_client_cls.assert_called_once_with(
            vault_url=vault_uri, credential=provider.session
        )

    def test_get_keys_without_vault_uri_skips_rotation_policies(self):
        mock_client = MagicMock()
        mock_client.keys.list.return_value = []

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        provider = set_mocked_azure_provider()

        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.KeyClient"
        ) as mock_key_client_cls:
            keys = keyvault._get_keys(
                AZURE_SUBSCRIPTION_ID, RESOURCE_GROUP, "my-vault", "", provider
            )

        assert keys == []
        mock_key_client_cls.assert_not_called()

    def test_get_keys_adds_the_rotation_policy_of_each_key(self):
        key = MagicMock()
        key.name = "key"
        mock_client = MagicMock()
        mock_client.keys.list.return_value = [key]

        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            keyvault = KeyVault(set_mocked_azure_provider())

        keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
        provider = set_mocked_azure_provider()

        with patch(
            "prowler.providers.azure.services.keyvault.keyvault_service.KeyClient"
        ) as mock_key_client_cls:
            key_client = mock_key_client_cls.return_value
            key_client.list_properties_of_keys.return_value = [key]
            key_client.get_key_rotation_policy.return_value = MagicMock(
                lifetime_actions=[MagicMock(action="Rotate")]
            )
            keys = keyvault._get_keys(
                AZURE_SUBSCRIPTION_ID,
                RESOURCE_GROUP,
                "my-vault",
                "https://my-vault.vault.azure.net/",
                provider,
            )

        assert len(keys) == 1
        assert keys[0].rotation_policy.lifetime_actions[0].action == "Rotate"


def scan_many_key_vaults(connection):
    """Scan more vaults than workers and send the rotation action of each one."""

    def key_vault(index):
        vault = MagicMock()
        vault.id = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.KeyVault/vaults/vault-{index}"
        vault.name = f"vault-{index}"
        vault.properties.vault_uri = f"https://vault-{index}.vault.azure.net/"
        return vault

    key = MagicMock()
    key.name = "key"
    rotation_policy = MagicMock(lifetime_actions=[MagicMock(action="Rotate")])
    mock_client = MagicMock()
    mock_client.vaults.list_by_subscription.return_value = [
        key_vault(index) for index in range(25)
    ]
    mock_client.keys.list.return_value = [key]
    mock_client.secrets.list.return_value = []

    with (
        patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=MagicMock(),
        ),
        patch(
            "prowler.providers.azure.services.monitor.monitor_service.Monitor",
            new=MagicMock(),
        ),
    ):
        from prowler.providers.azure.services.keyvault.keyvault_service import KeyVault

        with patch.object(KeyVault, "_get_key_vaults", return_value={}):
            keyvault = KeyVault(set_mocked_azure_provider())

    keyvault.clients = {AZURE_SUBSCRIPTION_ID: mock_client}
    keyvault.resource_groups = None

    with patch(
        "prowler.providers.azure.services.keyvault.keyvault_service.KeyClient"
    ) as mock_key_client_cls:
        key_client = mock_key_client_cls.return_value
        key_client.list_properties_of_keys.return_value = [key]
        key_client.get_key_rotation_policy.return_value = rotation_policy
        vaults = keyvault._get_key_vaults(set_mocked_azure_provider())

    connection.send(
        [
            vault.keys[0].rotation_policy.lifetime_actions[0].action
            for vault in vaults[AZURE_SUBSCRIPTION_ID]
        ]
    )


class Test_KeyVault_many_vaults:
    def test_get_key_vaults_with_more_vaults_than_workers(self):
        # A deadlocked scan can only be stopped from outside its process.
        context = get_context("spawn")
        receiver, sender = context.Pipe(duplex=False)
        scan = context.Process(target=scan_many_key_vaults, args=(sender,))
        scan.start()
        sender.close()
        try:
            assert receiver.poll(timeout=30), "The scan of the Key Vaults is blocked"
            assert receiver.recv() == ["Rotate"] * 25
        finally:
            scan.kill()
            scan.join()
            receiver.close()


class Test_KeyVault_process_single_keyvault:
    def _build_keyvault_service(self):
        mock_provider = MagicMock()
        mock_provider.identity = MagicMock()
        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mock_provider,
            ),
            patch(
                "prowler.providers.azure.services.monitor.monitor_service.Monitor",
                new=MagicMock(),
            ),
            patch(
                "prowler.providers.azure.services.keyvault.keyvault_service.KeyVault._get_key_vaults",
                return_value={},
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVault,
            )

            return KeyVault(set_mocked_azure_provider())

    def test_process_single_keyvault_extracts_private_endpoint_statuses(self):
        from azure.mgmt.keyvault.v2023_07_01.models import (
            PrivateEndpointConnectionItem,
            PrivateLinkServiceConnectionState,
            Sku,
            Vault,
        )
        from azure.mgmt.keyvault.v2023_07_01.models import (
            VaultProperties as AzureVaultProperties,
        )

        keyvault_service = self._build_keyvault_service()
        vault = Vault(
            location="westeurope",
            properties=AzureVaultProperties(
                tenant_id="tenant-id",
                sku=Sku(family="A", name="standard"),
                public_network_access="Enabled",
            ),
        )
        vault.id = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.KeyVault/vaults/my-vault"
        vault.name = "my-vault"
        vault.properties.private_endpoint_connections = [
            PrivateEndpointConnectionItem(
                id="conn-approved",
                private_link_service_connection_state=PrivateLinkServiceConnectionState(
                    status="Approved"
                ),
            ),
            PrivateEndpointConnectionItem(
                id="conn-pending",
                private_link_service_connection_state=PrivateLinkServiceConnectionState(
                    status="Pending"
                ),
            ),
            PrivateEndpointConnectionItem(
                id="conn-rejected",
                private_link_service_connection_state=PrivateLinkServiceConnectionState(
                    status="Rejected"
                ),
            ),
            PrivateEndpointConnectionItem(
                id="conn-disconnected",
                private_link_service_connection_state=PrivateLinkServiceConnectionState(
                    status="Disconnected"
                ),
            ),
            PrivateEndpointConnectionItem(
                id="conn-no-state",
                private_link_service_connection_state=None,
            ),
        ]

        with (
            patch.object(keyvault_service, "_get_keys", return_value=[]),
            patch.object(keyvault_service, "_get_secrets", return_value=[]),
            patch.object(
                keyvault_service, "_get_vault_monitor_settings", return_value=[]
            ),
        ):
            info = keyvault_service._process_single_keyvault(
                {
                    "subscription": AZURE_SUBSCRIPTION_ID,
                    "keyvault": vault,
                    "provider": set_mocked_azure_provider(),
                }
            )

        assert info is not None
        assert info.properties.public_network_access_disabled is False
        assert [
            (conn.id, conn.status)
            for conn in info.properties.private_endpoint_connections
        ] == [
            ("conn-approved", "Approved"),
            ("conn-pending", "Pending"),
            ("conn-rejected", "Rejected"),
            ("conn-disconnected", "Disconnected"),
            ("conn-no-state", None),
        ]

    def test_process_single_keyvault_public_network_access_variants(self):
        from azure.mgmt.keyvault.v2023_07_01.models import (
            Sku,
            Vault,
        )
        from azure.mgmt.keyvault.v2023_07_01.models import (
            VaultProperties as AzureVaultProperties,
        )

        keyvault_service = self._build_keyvault_service()
        cases = [
            ("Disabled", True),
            ("disabled", True),
            ("Enabled", False),
            (None, False),
        ]

        with (
            patch.object(keyvault_service, "_get_keys", return_value=[]),
            patch.object(keyvault_service, "_get_secrets", return_value=[]),
            patch.object(
                keyvault_service, "_get_vault_monitor_settings", return_value=[]
            ),
        ):
            for raw_value, expected in cases:
                vault = Vault(
                    location="westeurope",
                    properties=AzureVaultProperties(
                        tenant_id="tenant-id",
                        sku=Sku(family="A", name="standard"),
                        public_network_access=raw_value,
                    ),
                )
                vault.id = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.KeyVault/vaults/my-vault"
                vault.name = "my-vault"

                info = keyvault_service._process_single_keyvault(
                    {
                        "subscription": AZURE_SUBSCRIPTION_ID,
                        "keyvault": vault,
                        "provider": set_mocked_azure_provider(),
                    }
                )
                assert info is not None
                assert info.properties.public_network_access_disabled is expected
                assert info.properties.private_endpoint_connections == []
