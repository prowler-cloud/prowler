from unittest import mock
from uuid import uuid4

from prowler.providers.azure.services.sqlserver.sqlserver_service import Server
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)


class Test_sqlserver_public_network_access_disabled:
    def test_no_sql_servers(self):
        sqlserver_client = mock.MagicMock()
        sqlserver_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }
        sqlserver_client.sql_servers = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled.sqlserver_client",
                new=sqlserver_client,
            ),
        ):
            from prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled import (
                sqlserver_public_network_access_disabled,
            )

            check = sqlserver_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_sql_servers_public_network_access_disabled(self):
        sqlserver_client = mock.MagicMock()
        sqlserver_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }
        sql_server_name = "SQL Server Name"
        sql_server_id = str(uuid4())
        sqlserver_client.sql_servers = {
            AZURE_SUBSCRIPTION_ID: [
                Server(
                    id=sql_server_id,
                    name=sql_server_name,
                    public_network_access="Disabled",
                    minimal_tls_version="1.2",
                    administrators=None,
                    auditing_policies=None,
                    firewall_rules=None,
                    location="location",
                )
            ]
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled.sqlserver_client",
                new=sqlserver_client,
            ),
        ):
            from prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled import (
                sqlserver_public_network_access_disabled,
            )

            check = sqlserver_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"SQL Server {sql_server_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} has public network access disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == sql_server_name
            assert result[0].resource_id == sql_server_id
            assert result[0].location == "location"

    def test_sql_servers_public_network_access_enabled(self):
        sqlserver_client = mock.MagicMock()
        sqlserver_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }
        sql_server_name = "SQL Server Name"
        sql_server_id = str(uuid4())
        sqlserver_client.sql_servers = {
            AZURE_SUBSCRIPTION_ID: [
                Server(
                    id=sql_server_id,
                    name=sql_server_name,
                    public_network_access="Enabled",
                    minimal_tls_version="1.2",
                    administrators=None,
                    auditing_policies=None,
                    firewall_rules=None,
                    location="location",
                )
            ]
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled.sqlserver_client",
                new=sqlserver_client,
            ),
        ):
            from prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled import (
                sqlserver_public_network_access_disabled,
            )

            check = sqlserver_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"SQL Server {sql_server_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} does not have public network access disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == sql_server_name
            assert result[0].resource_id == sql_server_id
            assert result[0].location == "location"

    def test_sql_servers_public_network_access_not_set(self):
        sqlserver_client = mock.MagicMock()
        sqlserver_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }
        sql_server_name = "SQL Server Name"
        sql_server_id = str(uuid4())
        sqlserver_client.sql_servers = {
            AZURE_SUBSCRIPTION_ID: [
                Server(
                    id=sql_server_id,
                    name=sql_server_name,
                    public_network_access=None,
                    minimal_tls_version="1.2",
                    administrators=None,
                    auditing_policies=None,
                    firewall_rules=None,
                    location="location",
                )
            ]
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled.sqlserver_client",
                new=sqlserver_client,
            ),
        ):
            from prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled import (
                sqlserver_public_network_access_disabled,
            )

            check = sqlserver_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"SQL Server {sql_server_name} from subscription {AZURE_SUBSCRIPTION_DISPLAY} does not have public network access disabled."
            )
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[0].resource_name == sql_server_name
            assert result[0].resource_id == sql_server_id
            assert result[0].location == "location"

    def test_sql_servers_mixed_public_network_access(self):
        sqlserver_client = mock.MagicMock()
        sqlserver_client.subscriptions = {
            AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
        }
        sqlserver_client.sql_servers = {
            AZURE_SUBSCRIPTION_ID: [
                Server(
                    id=str(uuid4()),
                    name=name,
                    public_network_access=public_network_access,
                    minimal_tls_version="1.2",
                    administrators=None,
                    auditing_policies=None,
                    firewall_rules=None,
                    location="location",
                )
                for name, public_network_access in [
                    ("private-server", "Disabled"),
                    ("public-server", "Enabled"),
                ]
            ]
        }

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled.sqlserver_client",
                new=sqlserver_client,
            ),
        ):
            from prowler.providers.azure.services.sqlserver.sqlserver_public_network_access_disabled.sqlserver_public_network_access_disabled import (
                sqlserver_public_network_access_disabled,
            )

            check = sqlserver_public_network_access_disabled()
            result = check.execute()
            assert len(result) == 2
            assert {report.resource_name: report.status for report in result} == {
                "private-server": "PASS",
                "public-server": "FAIL",
            }
