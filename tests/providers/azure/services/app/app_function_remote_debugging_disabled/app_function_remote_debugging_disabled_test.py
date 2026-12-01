from unittest import mock
from uuid import uuid4

from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    set_mocked_azure_provider,
)


class Test_app_function_remote_debugging_disabled:
    def test_no_subscriptions(self):
        app_client = mock.MagicMock()
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled import (
                app_function_remote_debugging_disabled,
            )

            app_client.functions = {}

            check = app_function_remote_debugging_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_subscription_empty(self):
        app_client = mock.MagicMock()
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled import (
                app_function_remote_debugging_disabled,
            )

            app_client.functions = {AZURE_SUBSCRIPTION_ID: {}}

            check = app_function_remote_debugging_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_function_configuration_unavailable(self):
        app_client = mock.MagicMock()
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled import (
                app_function_remote_debugging_disabled,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp

            function_id = str(uuid4())

            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id: FunctionApp(
                        id=function_id,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(type="SystemAssigned"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="Disabled",
                        remote_debugging_enabled=None,
                    ),
                }
            }

            check = app_function_remote_debugging_disabled()
            result = check.execute()
            assert len(result) == 0

    def test_function_remote_debugging_enabled(self):
        app_client = mock.MagicMock()
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled import (
                app_function_remote_debugging_disabled,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp

            function_id = str(uuid4())

            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id: FunctionApp(
                        id=function_id,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(type="SystemAssigned"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="Disabled",
                        remote_debugging_enabled=True,
                    ),
                }
            }

            check = app_function_remote_debugging_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Function function1 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has remote debugging enabled."
            )
            assert result[0].resource_name == "function1"
            assert result[0].resource_id == function_id
            assert result[0].location == "West Europe"
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID

    def test_function_remote_debugging_disabled(self):
        app_client = mock.MagicMock()
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled import (
                app_function_remote_debugging_disabled,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp

            function_id = str(uuid4())

            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id: FunctionApp(
                        id=function_id,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(type="SystemAssigned"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="Disabled",
                        remote_debugging_enabled=False,
                    ),
                }
            }

            check = app_function_remote_debugging_disabled()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Function function1 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has remote debugging disabled."
            )
            assert result[0].resource_name == "function1"
            assert result[0].resource_id == function_id
            assert result[0].location == "West Europe"
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID

    def test_multiple_functions(self):
        app_client = mock.MagicMock()
        app_client.subscriptions = {AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_azure_provider(),
            ),
            mock.patch(
                "prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled.app_client",
                new=app_client,
            ),
        ):
            from prowler.providers.azure.services.app.app_function_remote_debugging_disabled.app_function_remote_debugging_disabled import (
                app_function_remote_debugging_disabled,
            )
            from prowler.providers.azure.services.app.app_service import FunctionApp

            function_id_1 = str(uuid4())
            function_id_2 = str(uuid4())
            function_id_3 = str(uuid4())

            app_client.functions = {
                AZURE_SUBSCRIPTION_ID: {
                    function_id_1: FunctionApp(
                        id=function_id_1,
                        name="function1",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(type="SystemAssigned"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="Disabled",
                        remote_debugging_enabled=True,
                    ),
                    function_id_2: FunctionApp(
                        id=function_id_2,
                        name="function2",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(type="SystemAssigned"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="Disabled",
                        remote_debugging_enabled=False,
                    ),
                    function_id_3: FunctionApp(
                        id=function_id_3,
                        name="function3",
                        location="West Europe",
                        kind="functionapp,linux",
                        function_keys={},
                        environment_variables={},
                        identity=mock.MagicMock(type="SystemAssigned"),
                        public_access=False,
                        vnet_subnet_id=None,
                        ftps_state="Disabled",
                        remote_debugging_enabled=None,
                    ),
                }
            }

            check = app_function_remote_debugging_disabled()
            result = check.execute()
            assert len(result) == 2
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Function function1 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has remote debugging enabled."
            )
            assert result[0].resource_name == "function1"
            assert result[0].resource_id == function_id_1
            assert result[0].location == "West Europe"
            assert result[0].subscription == AZURE_SUBSCRIPTION_ID
            assert result[1].status == "PASS"
            assert (
                result[1].status_extended
                == f"Function function2 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has remote debugging disabled."
            )
            assert result[1].resource_name == "function2"
            assert result[1].resource_id == function_id_2
            assert result[1].location == "West Europe"
            assert result[1].subscription == AZURE_SUBSCRIPTION_ID
