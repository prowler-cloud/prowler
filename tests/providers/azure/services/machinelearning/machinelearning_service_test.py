from unittest.mock import MagicMock, patch

from azure.core.exceptions import ResourceNotFoundError
from azure.mgmt.resource.resources.models import (
    GenericResource,
    GenericResourceExpanded,
)

from prowler.providers.azure.services.machinelearning.machinelearning_service import (
    WORKSPACE_API_VERSION,
    WORKSPACE_RESOURCE_TYPE,
    MachineLearning,
    Workspace,
)
from tests.providers.azure.azure_fixtures import (
    AZURE_SUBSCRIPTION_ID,
    RESOURCE_GROUP,
    set_mocked_azure_provider,
)

SERVICE_PATH = (
    "prowler.providers.azure.services.machinelearning.machinelearning_service"
)
WORKSPACE_ID = f"/subscriptions/{AZURE_SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.MachineLearningServices/workspaces/hub1"
TYPE_FILTER = f"resourceType eq '{WORKSPACE_RESOURCE_TYPE}'"


def build_workspace_resource(
    workspace_id=WORKSPACE_ID, kind="Hub", properties=None, tags=None
):
    return GenericResource.deserialize(
        {
            "id": workspace_id,
            "name": workspace_id.split("/")[-1],
            "type": WORKSPACE_RESOURCE_TYPE,
            "location": "eastus",
            "kind": kind,
            "tags": tags,
            "properties": properties if properties is not None else {},
        }
    )


def build_private_endpoint_connection(status):
    return {
        "properties": {
            "privateEndpoint": {"id": "pe-id"},
            "privateLinkServiceConnectionState": {"status": status},
        }
    }


def failing_pager():
    # The SDK sends the request when the pager is iterated, not when it is created.
    pager = MagicMock()
    pager.__iter__.side_effect = Exception("forbidden")
    return pager


def build_client(*resources):
    client = MagicMock()
    listed = [GenericResourceExpanded.deserialize({"id": r.id}) for r in resources]
    client.resources.list.return_value = listed
    client.resources.list_by_resource_group.return_value = listed
    by_id = {r.id: r for r in resources}
    client.resources.get_by_id.side_effect = lambda resource_id, _: by_id[resource_id]
    return client


def build_service(client, resource_groups=None):
    with patch(f"{SERVICE_PATH}.MachineLearning._get_workspaces", return_value={}):
        machinelearning = MachineLearning(set_mocked_azure_provider())
    machinelearning.clients = {AZURE_SUBSCRIPTION_ID: client}
    machinelearning.resource_groups = resource_groups
    return machinelearning


class Test_MachineLearning_Service:
    def test_get_client(self):
        with patch(f"{SERVICE_PATH}.MachineLearning._get_workspaces", return_value={}):
            machinelearning = MachineLearning(set_mocked_azure_provider())
        assert (
            machinelearning.clients[AZURE_SUBSCRIPTION_ID].__class__.__name__
            == "ResourceManagementClient"
        )

    def test_workspace_mapped(self):
        client = build_client(
            build_workspace_resource(
                tags={"env": "prod"},
                properties={
                    "publicNetworkAccess": "Disabled",
                    "hubResourceId": "hub-id",
                    "privateEndpointConnections": [
                        build_private_endpoint_connection("Approved"),
                        build_private_endpoint_connection("Pending"),
                        {"properties": None},
                    ],
                },
            )
        )

        service = build_service(client)
        result = service._get_workspaces()

        client.resources.list.assert_called_once_with(filter=TYPE_FILTER)
        client.resources.get_by_id.assert_called_once_with(
            WORKSPACE_ID, WORKSPACE_API_VERSION
        )
        assert result[AZURE_SUBSCRIPTION_ID][WORKSPACE_ID] == Workspace(
            id=WORKSPACE_ID,
            name="hub1",
            location="eastus",
            kind="Hub",
            tags={"env": "prod"},
            public_network_access=False,
            private_endpoint_connection_statuses=["Approved", "Pending"],
            hub_resource_id="hub-id",
        )
        assert service.workspaces_lookup_failed == set()
        assert service.workspace_reads_failed == set()

    def test_missing_settings_count_as_public_without_private_endpoints(self):
        client = build_client(build_workspace_resource(kind=None))

        workspace = build_service(client)._get_workspaces()[AZURE_SUBSCRIPTION_ID][
            WORKSPACE_ID
        ]

        assert workspace.kind == ""
        assert workspace.tags == {}
        assert workspace.public_network_access is True
        assert workspace.private_endpoint_connection_statuses == []
        assert workspace.hub_resource_id is None

    def test_public_network_access_is_case_insensitive(self):
        client = build_client(
            build_workspace_resource(properties={"publicNetworkAccess": "disabled"})
        )

        workspace = build_service(client)._get_workspaces()[AZURE_SUBSCRIPTION_ID][
            WORKSPACE_ID
        ]

        assert workspace.public_network_access is False

    def test_workspace_without_properties(self):
        resource = GenericResource.deserialize(
            {"id": WORKSPACE_ID, "name": "hub1", "location": "eastus"}
        )
        assert resource.properties is None
        client = build_client(resource)

        workspace = build_service(client)._get_workspaces()[AZURE_SUBSCRIPTION_ID][
            WORKSPACE_ID
        ]

        assert workspace.public_network_access is True
        assert workspace.private_endpoint_connection_statuses == []
        assert workspace.hub_resource_id is None

    def test_single_resource_group(self):
        client = build_client(build_workspace_resource())

        result = build_service(
            client, {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]}
        )._get_workspaces()

        client.resources.list_by_resource_group.assert_called_once_with(
            resource_group_name=RESOURCE_GROUP, filter=TYPE_FILTER
        )
        client.resources.list.assert_not_called()
        assert WORKSPACE_ID in result[AZURE_SUBSCRIPTION_ID]

    def test_list_failure_leaves_subscription_empty(self):
        client = MagicMock()
        client.resources.list.return_value = failing_pager()

        service = build_service(client)
        result = service._get_workspaces()

        assert result == {AZURE_SUBSCRIPTION_ID: {}}
        assert service.workspaces_lookup_failed == {AZURE_SUBSCRIPTION_ID}

    def test_list_failure_does_not_drop_other_subscriptions(self):
        failing_client = MagicMock()
        failing_client.resources.list.return_value = failing_pager()

        service = build_service(failing_client)
        service.clients["other-subscription"] = build_client(build_workspace_resource())
        result = service._get_workspaces()

        assert result[AZURE_SUBSCRIPTION_ID] == {}
        assert list(result["other-subscription"]) == [WORKSPACE_ID]
        assert service.workspaces_lookup_failed == {AZURE_SUBSCRIPTION_ID}

    def test_failed_resource_group_is_recorded_and_others_kept(self):
        client = build_client(build_workspace_resource())
        listed = client.resources.list_by_resource_group.return_value
        client.resources.list_by_resource_group.side_effect = [
            failing_pager(),
            listed,
        ]

        service = build_service(
            client, {AZURE_SUBSCRIPTION_ID: ["other-rg", RESOURCE_GROUP]}
        )
        result = service._get_workspaces()

        assert list(result[AZURE_SUBSCRIPTION_ID]) == [WORKSPACE_ID]
        assert service.workspaces_lookup_failed == {AZURE_SUBSCRIPTION_ID}

    def test_missing_resource_group_is_not_a_failed_lookup(self):
        client = MagicMock()
        client.resources.list_by_resource_group.side_effect = ResourceNotFoundError()

        service = build_service(client, {AZURE_SUBSCRIPTION_ID: [RESOURCE_GROUP]})
        result = service._get_workspaces()

        assert result == {AZURE_SUBSCRIPTION_ID: {}}
        assert service.workspaces_lookup_failed == set()

    def test_one_unreadable_workspace_does_not_drop_others(self):
        other_id = WORKSPACE_ID.replace("hub1", "project1")
        client = build_client(
            build_workspace_resource(),
            build_workspace_resource(workspace_id=other_id, kind="Project"),
        )
        readable = client.resources.get_by_id.side_effect

        def get_by_id(resource_id, api_version):
            if resource_id == WORKSPACE_ID:
                raise Exception("not found")
            return readable(resource_id, api_version)

        client.resources.get_by_id.side_effect = get_by_id

        service = build_service(client)
        result = service._get_workspaces()

        assert list(result[AZURE_SUBSCRIPTION_ID]) == [other_id]
        assert service.workspace_reads_failed == {WORKSPACE_ID}
