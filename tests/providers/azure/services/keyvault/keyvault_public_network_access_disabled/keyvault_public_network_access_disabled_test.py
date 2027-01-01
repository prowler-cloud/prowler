from unittest import mock
from uuid import uuid4

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)


class Test_keyvault_public_network_access_disabled:
    def test_no_key_vaults(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_client.key_vaults = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled import (
                keyvault_public_network_access_disabled,
            )

            check = keyvault_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_key_vault_without_properties_skipped(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled import (
                keyvault_public_network_access_disabled,
            )
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVaultInfo,
            )

            keyvault_client.key_vaults = {
                AZURE_SUBSCRIPTION_ID: [
                    KeyVaultInfo(
                        id=str(uuid4()),
                        name="vault-no-props",
                        location="westeurope",
                        resource_group="resource_group",
                        properties=None,
                    )
                ]
            }

            check = keyvault_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_key_vault_public_network_access_disabled(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_name = "Keyvault Disabled"
        keyvault_id = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled import (
                keyvault_public_network_access_disabled,
            )
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVaultInfo,
                VaultProperties,
            )

            keyvault_client.key_vaults = {
                AZURE_SUBSCRIPTION_ID: [
                    KeyVaultInfo(
                        id=keyvault_id,
                        name=keyvault_name,
                        location="westeurope",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                            public_network_access_disabled=True,
                        ),
                    )
                ]
            }

            check = keyvault_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Keyvault {keyvault_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} has public network access disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == keyvault_name
            assert result[0].resource_id == keyvault_id
            assert result[0].location == "westeurope"

    def test_key_vault_public_network_access_enabled_even_with_private_endpoint(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_name = "Keyvault Enabled"
        keyvault_id = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled import (
                keyvault_public_network_access_disabled,
            )
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVaultInfo,
                PrivateEndpointConnection,
                VaultProperties,
            )

            keyvault_client.key_vaults = {
                AZURE_SUBSCRIPTION_ID: [
                    KeyVaultInfo(
                        id=keyvault_id,
                        name=keyvault_name,
                        location="westeurope",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[
                                PrivateEndpointConnection(id="id1", status="Approved")
                            ],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                            public_network_access_disabled=False,
                        ),
                    )
                ]
            }

            check = keyvault_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Keyvault {keyvault_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} has public network access enabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == keyvault_name
            assert result[0].resource_id == keyvault_id
            assert result[0].location == "westeurope"

    def test_multiple_key_vaults_mixed_statuses(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        id_disabled = str(uuid4())
        id_enabled = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_public_network_access_disabled.keyvault_public_network_access_disabled import (
                keyvault_public_network_access_disabled,
            )
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVaultInfo,
                VaultProperties,
            )

            keyvault_client.key_vaults = {
                AZURE_SUBSCRIPTION_ID: [
                    KeyVaultInfo(
                        id=id_disabled,
                        name="vault-disabled",
                        location="westeurope",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                            public_network_access_disabled=True,
                        ),
                    ),
                    KeyVaultInfo(
                        id=id_enabled,
                        name="vault-enabled",
                        location="eastus",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                            public_network_access_disabled=False,
                        ),
                    ),
                ]
            }

            check = keyvault_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 2
            by_id = {r.resource_id: r for r in result}
            assert by_id[id_disabled].status == "PASS"
            assert by_id[id_disabled].location == "westeurope"
            assert by_id[id_enabled].status == "FAIL"
            assert by_id[id_enabled].location == "eastus"
