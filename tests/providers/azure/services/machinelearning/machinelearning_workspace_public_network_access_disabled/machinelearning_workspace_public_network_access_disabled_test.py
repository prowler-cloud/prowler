from unittest import mock

from prowler.providers.azure.services.machinelearning.machinelearning_service import (
    Workspace,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_DISPLAY,
    AZURE_SUBSCRIPTION_ID,
    AZURE_SUBSCRIPTION_NAME,
    RESOURCE_GROUP,
    set_mocked_azure_provider,
)

CHECK = "machinelearning_workspace_public_network_access_disabled"
CHECK_PATH = f"prowler.providers.azure.services.machinelearning.{CHECK}.{CHECK}"
WORKSPACE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.MachineLearningServices/workspaces/hub1"
PREFIX = f"Machine Learning workspace hub1 (kind Hub) from subscription {AZURE_SUBSCRIPTION_DISPLAY}"


def build_workspace(
    workspace_id=WORKSPACE_ID,
    kind="Hub",
    public_network_access=True,
    private_endpoint_connection_statuses=None,
    tags=None,
) -> Workspace:
    return Workspace(
        id=workspace_id,
        name=workspace_id.split("/")[-1],
        location="eastus",
        kind=kind,
        tags=tags or {},
        public_network_access=public_network_access,
        private_endpoint_connection_statuses=private_endpoint_connection_statuses or [],
    )


def run_check(workspaces):
    machinelearning_client = mock.MagicMock()
    machinelearning_client.subscriptions = {
        AZURE_SUBSCRIPTION_ID: AZURE_SUBSCRIPTION_NAME
    }
    machinelearning_client.workspaces = workspaces
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_azure_provider(),
        ),
        mock.patch(
            "prowler.providers.azure.services.machinelearning.machinelearning_service.MachineLearning._get_workspaces",
            return_value={},
        ),
        mock.patch(f"{CHECK_PATH}.machinelearning_client", new=machinelearning_client),
    ):
        from prowler.providers.azure.services.machinelearning.machinelearning_workspace_public_network_access_disabled.machinelearning_workspace_public_network_access_disabled import (
            machinelearning_workspace_public_network_access_disabled,
        )

        return machinelearning_workspace_public_network_access_disabled().execute()


class Test_machinelearning_workspace_public_network_access_disabled:
    def test_no_workspaces(self):
        assert run_check({}) == []

    def test_public_network_access_enabled(self):
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(tags={"env": "prod"})
                }
            }
        )
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == f"{PREFIX} has public network access enabled."
        )
        assert result[0].resource_tags == {"env": "prod"}
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_id == WORKSPACE_ID
        assert result[0].resource_name == "hub1"
        assert result[0].location == "eastus"

    def test_public_network_access_disabled(self):
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(public_network_access=False)
                }
            }
        )
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended == f"{PREFIX} has public network access disabled."
        )
        assert result[0].resource_id == WORKSPACE_ID

    def test_one_finding_per_workspace_and_no_kind(self):
        other_id = WORKSPACE_ID.replace("hub1", "workspace2")
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(public_network_access=False),
                    other_id: build_workspace(workspace_id=other_id, kind=""),
                }
            }
        )
        assert [(r.resource_name, r.status) for r in result] == [
            ("hub1", "PASS"),
            ("workspace2", "FAIL"),
        ]
        assert (
            result[1].status_extended
            == f"Machine Learning workspace workspace2 from subscription {AZURE_SUBSCRIPTION_DISPLAY} has public network access enabled."
        )
