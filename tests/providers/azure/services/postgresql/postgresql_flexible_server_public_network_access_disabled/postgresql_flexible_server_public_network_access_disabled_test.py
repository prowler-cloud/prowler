from unittest import mock
from uuid import uuid4

from prowler.providers.azure.services.postgresql.postgresql_service import Server
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)

CHECK_MODULE = "prowler.providers.azure.services.postgresql.postgresql_flexible_server_public_network_access_disabled.postgresql_flexible_server_public_network_access_disabled"


def _make_server(server_id, server_name, public_network_access):
    return Server(
        id=server_id,
        name=server_name,
        resource_group="resource_group",
        location="eastus",
        require_secure_transport="ON",
        active_directory_auth="ENABLED",
        entra_id_admins=[],
        log_checkpoints="ON",
        log_connections="ON",
        log_disconnections="ON",
        connection_throttling="ON",
        log_retention_days="3",
        firewall=[],
        public_network_access=public_network_access,
    )


def _make_client(flexible_servers):
    postgresql_client = mock.MagicMock()
    postgresql_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}
    postgresql_client.flexible_servers = flexible_servers
    return postgresql_client


class Test_postgresql_flexible_server_public_network_access_disabled:
    def test_no_postgresql_flexible_servers(self):
        postgresql_client = _make_client({})

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.postgresql_client",
                new=postgresql_client,
            ),
        ):
            from prowler.providers.azure.services.postgresql.postgresql_flexible_server_public_network_access_disabled.postgresql_flexible_server_public_network_access_disabled import (
                postgresql_flexible_server_public_network_access_disabled,
            )

            check = postgresql_flexible_server_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_postgresql_public_network_access_disabled(self):
        server_id = str(uuid4())
        server_name = "test-server"
        postgresql_client = _make_client(
            {AZURE_SUBSCRIPTION_ID: [_make_server(server_id, server_name, "Disabled")]}
        )

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.postgresql_client",
                new=postgresql_client,
            ),
        ):
            from prowler.providers.azure.services.postgresql.postgresql_flexible_server_public_network_access_disabled.postgresql_flexible_server_public_network_access_disabled import (
                postgresql_flexible_server_public_network_access_disabled,
            )

            check = postgresql_flexible_server_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Flexible Postgresql server {server_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} has public network access disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == server_name
            assert result[0].resource_id == server_id
            assert result[0].location == "eastus"

    def test_postgresql_public_network_access_enabled(self):
        server_id = str(uuid4())
        server_name = "test-server"
        postgresql_client = _make_client(
            {AZURE_SUBSCRIPTION_ID: [_make_server(server_id, server_name, "Enabled")]}
        )

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.postgresql_client",
                new=postgresql_client,
            ),
        ):
            from prowler.providers.azure.services.postgresql.postgresql_flexible_server_public_network_access_disabled.postgresql_flexible_server_public_network_access_disabled import (
                postgresql_flexible_server_public_network_access_disabled,
            )

            check = postgresql_flexible_server_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Flexible Postgresql server {server_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} does not have public network access disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == server_name
            assert result[0].resource_id == server_id
            assert result[0].location == "eastus"

    def test_postgresql_public_network_access_unavailable(self):
        postgresql_client = _make_client(
            {AZURE_SUBSCRIPTION_ID: [_make_server(str(uuid4()), "test-server", None)]}
        )

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.postgresql_client",
                new=postgresql_client,
            ),
        ):
            from prowler.providers.azure.services.postgresql.postgresql_flexible_server_public_network_access_disabled.postgresql_flexible_server_public_network_access_disabled import (
                postgresql_flexible_server_public_network_access_disabled,
            )

            check = postgresql_flexible_server_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_postgresql_public_network_access_mixed(self):
        disabled_id = str(uuid4())
        enabled_id = str(uuid4())
        postgresql_client = _make_client(
            {
                AZURE_SUBSCRIPTION_ID: [
                    _make_server(disabled_id, "private-server", "Disabled"),
                    _make_server(enabled_id, "public-server", "Enabled"),
                ]
            }
        )

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                f"{CHECK_MODULE}.postgresql_client",
                new=postgresql_client,
            ),
        ):
            from prowler.providers.azure.services.postgresql.postgresql_flexible_server_public_network_access_disabled.postgresql_flexible_server_public_network_access_disabled import (
                postgresql_flexible_server_public_network_access_disabled,
            )

            check = postgresql_flexible_server_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 2
            assert result[0].status == "PASS"
            assert result[0].resource_id == disabled_id
            assert result[0].resource_name == "private-server"
            assert result[1].status == "FAIL"
            assert result[1].resource_id == enabled_id
            assert result[1].resource_name == "public-server"
