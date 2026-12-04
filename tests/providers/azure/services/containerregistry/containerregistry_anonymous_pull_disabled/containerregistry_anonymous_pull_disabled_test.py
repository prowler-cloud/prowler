from unittest import mock

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)

CHECK_MODULE = "prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled"


def build_registry(name: str, anonymous_pull_enabled):
    from prowler.providers.azure.services.containerregistry.containerregistry_service import (
        ContainerRegistryInfo,
    )

    return ContainerRegistryInfo(
        id=f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/mock_resource_group/providers/Microsoft.ContainerRegistry/registries/{name}",
        name=name,
        location="westeurope",
        resource_group="mock_resource_group",
        sku="Standard",
        login_server=f"{name}.azurecr.io",
        public_network_access=True,
        admin_user_enabled=False,
        monitor_diagnostic_settings=[],
        private_endpoint_connections=[],
        anonymous_pull_enabled=anonymous_pull_enabled,
    )


class Test_containerregistry_anonymous_pull_disabled:
    def test_no_subscriptions(self):
        containerregistry_client = mock.MagicMock()
        containerregistry_client.subscriptions = {}
        containerregistry_client.registries = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.containerregistry_client",
                new=containerregistry_client,
            ),
        ):
            from prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled import (
                containerregistry_anonymous_pull_disabled,
            )

            check = containerregistry_anonymous_pull_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_no_container_registries(self):
        containerregistry_client = mock.MagicMock()
        containerregistry_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }
        containerregistry_client.registries = {AZURE_SUBSCRIPTION_ID: {}}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.containerregistry_client",
                new=containerregistry_client,
            ),
        ):
            from prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled import (
                containerregistry_anonymous_pull_disabled,
            )

            check = containerregistry_anonymous_pull_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_fail(self):
        containerregistry_client = mock.MagicMock()
        containerregistry_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.containerregistry_client",
                new=containerregistry_client,
            ),
        ):
            from prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled import (
                containerregistry_anonymous_pull_disabled,
            )

            registry = build_registry("mockregistry", anonymous_pull_enabled=True)
            containerregistry_client.registries = {
                AZURE_SUBSCRIPTION_ID: {registry.id: registry}
            }

            check = containerregistry_anonymous_pull_disabled()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Container Registry mockregistry from subscription {AZURE_SUBSCRIPTION_DISPLAY} has anonymous pull enabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == "mockregistry"
            assert result[0].resource_id == registry.id
            assert result[0].location == "westeurope"

    def test_pass(self):
        containerregistry_client = mock.MagicMock()
        containerregistry_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.containerregistry_client",
                new=containerregistry_client,
            ),
        ):
            from prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled import (
                containerregistry_anonymous_pull_disabled,
            )

            registry = build_registry("mockregistry", anonymous_pull_enabled=False)
            containerregistry_client.registries = {
                AZURE_SUBSCRIPTION_ID: {registry.id: registry}
            }

            check = containerregistry_anonymous_pull_disabled()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Container Registry mockregistry from subscription {AZURE_SUBSCRIPTION_DISPLAY} has anonymous pull disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == "mockregistry"
            assert result[0].resource_id == registry.id
            assert result[0].location == "westeurope"

    def test_anonymous_pull_not_reported(self):
        containerregistry_client = mock.MagicMock()
        containerregistry_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.containerregistry_client",
                new=containerregistry_client,
            ),
        ):
            from prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled import (
                containerregistry_anonymous_pull_disabled,
            )

            registry = build_registry("mockregistry", anonymous_pull_enabled=None)
            containerregistry_client.registries = {
                AZURE_SUBSCRIPTION_ID: {registry.id: registry}
            }

            check = containerregistry_anonymous_pull_disabled()
            result = check.execute()

            assert len(result) == 0

    def test_multiple_registries(self):
        containerregistry_client = mock.MagicMock()
        containerregistry_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.containerregistry_client",
                new=containerregistry_client,
            ),
        ):
            from prowler.providers.azure.services.containerregistry.containerregistry_anonymous_pull_disabled.containerregistry_anonymous_pull_disabled import (
                containerregistry_anonymous_pull_disabled,
            )

            open_registry = build_registry("openregistry", anonymous_pull_enabled=True)
            closed_registry = build_registry(
                "closedregistry", anonymous_pull_enabled=False
            )
            unknown_registry = build_registry(
                "unknownregistry", anonymous_pull_enabled=None
            )
            containerregistry_client.registries = {
                AZURE_SUBSCRIPTION_ID: {
                    open_registry.id: open_registry,
                    closed_registry.id: closed_registry,
                    unknown_registry.id: unknown_registry,
                }
            }

            check = containerregistry_anonymous_pull_disabled()
            result = check.execute()

            assert len(result) == 2
            statuses = {finding.resource_name: finding.status for finding in result}
            assert statuses == {"openregistry": "FAIL", "closedregistry": "PASS"}
