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

CHECK = "machinelearning_workspace_uses_private_endpoint"
CHECK_PATH = f"prowler.providers.azure.services.machinelearning.{CHECK}.{CHECK}"
WORKSPACE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.MachineLearningServices/workspaces/hub1"
PREFIX = f"Machine Learning workspace hub1 (kind Hub) from subscription {AZURE_SUBSCRIPTION_DISPLAY}"


def build_workspace(
    workspace_id=WORKSPACE_ID,
    kind="Hub",
    public_network_access=True,
    private_endpoint_connection_statuses=None,
    hub_resource_id=None,
) -> Workspace:
    return Workspace(
        id=workspace_id,
        name=workspace_id.split("/")[-1],
        location="eastus",
        kind=kind,
        public_network_access=public_network_access,
        private_endpoint_connection_statuses=private_endpoint_connection_statuses or [],
        hub_resource_id=hub_resource_id,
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
        from prowler.providers.azure.services.machinelearning.machinelearning_workspace_uses_private_endpoint.machinelearning_workspace_uses_private_endpoint import (
            machinelearning_workspace_uses_private_endpoint,
        )

        return machinelearning_workspace_uses_private_endpoint().execute()


class Test_machinelearning_workspace_uses_private_endpoint:
    def test_no_workspaces(self):
        assert run_check({}) == []

    def test_no_private_endpoints(self):
        result = run_check({AZURE_SUBSCRIPTION_ID: {WORKSPACE_ID: build_workspace()}})
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"{PREFIX} has no approved private endpoint connection."
        )
        assert result[0].subscription == AZURE_SUBSCRIPTION_ID
        assert result[0].resource_id == WORKSPACE_ID
        assert result[0].resource_name == "hub1"
        assert result[0].location == "eastus"

    def test_only_unapproved_private_endpoints(self):
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(
                        private_endpoint_connection_statuses=[
                            "Pending",
                            "Rejected",
                            "Disconnected",
                            "Timeout",
                        ]
                    )
                }
            }
        )
        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_approved_private_endpoint(self):
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(
                        private_endpoint_connection_statuses=["Pending", "Approved"]
                    )
                }
            }
        )
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"{PREFIX} has an approved private endpoint connection."
        )
        assert result[0].resource_id == WORKSPACE_ID

    def test_status_is_case_insensitive(self):
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(
                        private_endpoint_connection_statuses=["approved"]
                    )
                }
            }
        )
        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_one_finding_per_workspace(self):
        other_id = WORKSPACE_ID.replace("hub1", "project1")
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(
                        private_endpoint_connection_statuses=["Approved"]
                    ),
                    other_id: build_workspace(workspace_id=other_id, kind="Project"),
                }
            }
        )
        assert [(r.resource_name, r.status) for r in result] == [
            ("hub1", "PASS"),
            ("project1", "FAIL"),
        ]

    def test_project_reached_through_hub_private_endpoint(self):
        project_id = WORKSPACE_ID.replace("hub1", "project1")
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(
                        private_endpoint_connection_statuses=["Approved"]
                    ),
                    project_id: build_workspace(
                        workspace_id=project_id,
                        kind="Project",
                        hub_resource_id=WORKSPACE_ID.upper(),
                    ),
                }
            }
        )
        assert [(r.resource_name, r.status) for r in result] == [
            ("hub1", "PASS"),
            ("project1", "PASS"),
        ]
        assert (
            result[1].status_extended
            == f"Machine Learning workspace project1 (kind Project) from subscription {AZURE_SUBSCRIPTION_DISPLAY} uses the approved private endpoint connection of its hub hub1."
        )

    def test_project_and_hub_without_private_endpoint(self):
        project_id = WORKSPACE_ID.replace("hub1", "project1")
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    WORKSPACE_ID: build_workspace(),
                    project_id: build_workspace(
                        workspace_id=project_id,
                        kind="Project",
                        hub_resource_id=WORKSPACE_ID,
                    ),
                }
            }
        )
        assert [(r.resource_name, r.status) for r in result] == [
            ("hub1", "FAIL"),
            ("project1", "FAIL"),
        ]
        assert (
            result[1].status_extended
            == f"Machine Learning workspace project1 (kind Project) from subscription {AZURE_SUBSCRIPTION_DISPLAY} has no approved private endpoint connection, and neither does its hub hub1."
        )

    def test_project_with_hub_outside_scan(self):
        project_id = WORKSPACE_ID.replace("hub1", "project1")
        other_project_id = WORKSPACE_ID.replace("hub1", "project2")
        hub_elsewhere = WORKSPACE_ID.replace(RESOURCE_GROUP, "other-rg")
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    project_id: build_workspace(
                        workspace_id=project_id,
                        kind="Project",
                        hub_resource_id=hub_elsewhere,
                    ),
                    other_project_id: build_workspace(
                        workspace_id=other_project_id,
                        kind="Project",
                        private_endpoint_connection_statuses=["Approved"],
                        hub_resource_id=hub_elsewhere,
                    ),
                }
            }
        )
        assert [(r.resource_name, r.status) for r in result] == [("project2", "PASS")]

    def test_project_with_hub_in_another_subscription(self):
        other_subscription_id = "00000000-0000-0000-0000-000000000001"
        hub_id = WORKSPACE_ID.replace(AZURE_SUBSCRIPTION_ID, other_subscription_id)
        project_id = WORKSPACE_ID.replace("hub1", "project1")
        result = run_check(
            {
                AZURE_SUBSCRIPTION_ID: {
                    project_id: build_workspace(
                        workspace_id=project_id,
                        kind="Project",
                        hub_resource_id=hub_id,
                    ),
                },
                other_subscription_id: {
                    hub_id: build_workspace(
                        workspace_id=hub_id,
                        private_endpoint_connection_statuses=["Approved"],
                    ),
                },
            }
        )
        assert [(r.resource_name, r.status) for r in result] == [
            ("project1", "PASS"),
            ("hub1", "PASS"),
        ]
