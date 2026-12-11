from unittest import mock
from uuid import uuid4

import pytest

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)


class Test_keyvault_private_endpoints:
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
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
            )

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 0

    def test_key_vaults_no_private_endpoints(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_name = "Keyvault Name"
        keyvault_id = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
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
                            enable_rbac_authorization=False,
                            private_endpoint_connections=[],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                        keys=[],
                        secrets=[],
                    )
                ]
            }

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Keyvault {keyvault_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} is not using private endpoints."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == keyvault_name
            assert result[0].resource_id == keyvault_id
            assert result[0].location == "westeurope"

    @pytest.mark.parametrize("status", ["Approved", "approved"])
    def test_key_vaults_using_approved_private_endpoints(self, status):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_name = "Keyvault Name"
        keyvault_id = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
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
                                PrivateEndpointConnection(id="id", status=status)
                            ],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                        keys=[],
                        secrets=[],
                    )
                ]
            }

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Keyvault {keyvault_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} is using private endpoints."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == keyvault_name
            assert result[0].resource_id == keyvault_id
            assert result[0].location == "westeurope"

    @pytest.mark.parametrize(
        "status", ["Pending", "Rejected", "Disconnected", None, ""]
    )
    def test_key_vaults_with_non_approved_private_endpoints_fail(self, status):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_name = "Keyvault Name"
        keyvault_id = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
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
                                PrivateEndpointConnection(id="id", status=status)
                            ],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                        keys=[],
                        secrets=[],
                    )
                ]
            }

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Keyvault {keyvault_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} has private endpoint connections, but none are approved."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == keyvault_name
            assert result[0].resource_id == keyvault_id
            assert result[0].location == "westeurope"

    def test_key_vaults_with_pending_and_approved_private_endpoints_pass(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        keyvault_name = "Keyvault Name"
        keyvault_id = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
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
                                PrivateEndpointConnection(
                                    id="id-pending", status="Pending"
                                ),
                                PrivateEndpointConnection(
                                    id="id-approved", status="Approved"
                                ),
                            ],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                        keys=[],
                        secrets=[],
                    )
                ]
            }

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Keyvault {keyvault_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} is using private endpoints."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == keyvault_name
            assert result[0].resource_id == keyvault_id
            assert result[0].location == "westeurope"

    def test_key_vault_without_properties_skipped(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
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

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 0

    def test_multiple_key_vaults_mixed_statuses(self):
        keyvault_client = mock.MagicMock()
        keyvault_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
        id_approved = str(uuid4())
        id_pending = str(uuid4())
        id_empty = str(uuid4())

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints.keyvault_client",
                new=keyvault_client,
            ),
        ):
            from prowler.providers.azure.services.keyvault.keyvault_private_endpoints.keyvault_private_endpoints import (
                keyvault_private_endpoints,
            )
            from prowler.providers.azure.services.keyvault.keyvault_service import (
                KeyVaultInfo,
                PrivateEndpointConnection,
                VaultProperties,
            )

            keyvault_client.key_vaults = {
                AZURE_SUBSCRIPTION_ID: [
                    KeyVaultInfo(
                        id=id_approved,
                        name="vault-approved",
                        location="westeurope",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[
                                PrivateEndpointConnection(
                                    id="conn-approved", status="Approved"
                                )
                            ],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                    ),
                    KeyVaultInfo(
                        id=id_pending,
                        name="vault-pending",
                        location="eastus",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[
                                PrivateEndpointConnection(
                                    id="conn-pending", status="Pending"
                                )
                            ],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                    ),
                    KeyVaultInfo(
                        id=id_empty,
                        name="vault-empty",
                        location="centralus",
                        resource_group="resource_group",
                        properties=VaultProperties(
                            tenant_id="tenantid",
                            enable_rbac_authorization=True,
                            private_endpoint_connections=[],
                            enable_soft_delete=True,
                            enable_purge_protection=True,
                        ),
                    ),
                ]
            }

            check = keyvault_private_endpoints()
            result = check.execute()
            assert len(result) == 3
            by_id = {r.resource_id: r for r in result}
            assert by_id[id_approved].status == "PASS"
            assert by_id[id_approved].location == "westeurope"
            assert by_id[id_pending].status == "FAIL"
            assert (
                by_id[id_pending].status_extended
                == f"Keyvault vault-pending from subscription {AZURE_SUBSCRIPTION_DISPLAY} has private endpoint connections, but none are approved."
            )
            assert by_id[id_empty].status == "FAIL"
            assert (
                by_id[id_empty].status_extended
                == f"Keyvault vault-empty from subscription {AZURE_SUBSCRIPTION_DISPLAY} is not using private endpoints."
            )
