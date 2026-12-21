from functools import partial
from typing import Optional

from azure.core.exceptions import ResourceNotFoundError
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.resource.resources.models import (
    GenericResource,
    GenericResourceExpanded,
)
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.azure.azure_provider import AzureProvider
from prowler.providers.azure.lib.service.service import AzureService

WORKSPACE_RESOURCE_TYPE = "Microsoft.MachineLearningServices/workspaces"
# Workspaces are read through the generic ARM API because the GA
# azure-mgmt-machinelearningservices SDK targets API 2020-08-01, whose workspace
# model has no publicNetworkAccess, kind or hubResourceId. 2024-04-01 is the
# first stable version with hubResourceId.
WORKSPACE_API_VERSION = "2024-04-01"


class MachineLearning(AzureService):
    """Azure Machine Learning workspaces (Microsoft.MachineLearningServices/workspaces).

    Covers every workspace kind, including Azure AI Foundry hubs and hub-based
    projects.
    """

    def __init__(self, provider: AzureProvider):
        """Initialize the Machine Learning service and read every workspace.

        Args:
            provider: The Azure provider with the credentials and subscriptions to audit.
        """
        super().__init__(ResourceManagementClient, provider)
        # Subscriptions whose workspaces could not be listed completely.
        self.workspaces_lookup_failed: set[str] = set()
        # IDs of listed workspaces that could not be read.
        self.workspace_reads_failed: set[str] = set()
        self.workspaces = self._get_workspaces()

    def _get_workspaces(self) -> dict[str, dict[str, "Workspace"]]:
        """Get Machine Learning workspaces for every audited subscription.

        A subscription is added to `workspaces_lookup_failed` when its listing,
        or the listing of an existing scoped resource group, fails. A workspace
        whose read fails is added to `workspace_reads_failed` and left out of
        the result.

        Returns:
            Workspaces keyed by subscription ID, then by workspace resource ID.
        """
        logger.info("MachineLearning - Getting workspaces...")
        workspaces = {}
        type_filter = f"resourceType eq '{WORKSPACE_RESOURCE_TYPE}'"
        for subscription, client in self.clients.items():
            workspaces[subscription] = {}
            try:
                listed_workspaces = self.list_with_rg_scope(
                    subscription,
                    partial(client.resources.list, filter=type_filter),
                    partial(
                        self._list_resource_group, subscription, client, type_filter
                    ),
                )
            except Exception as error:
                logger.error(
                    f"Subscription ID: {subscription} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
                self.workspaces_lookup_failed.add(subscription)
                continue
            for listed_workspace in listed_workspaces:
                try:
                    workspace = self._to_workspace(
                        client.resources.get_by_id(
                            listed_workspace.id, WORKSPACE_API_VERSION
                        )
                    )
                    workspaces[subscription][workspace.id] = workspace
                except Exception as error:
                    logger.error(
                        f"Subscription ID: {subscription} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )
                    self.workspace_reads_failed.add(listed_workspace.id)
        return workspaces

    def _list_resource_group(
        self,
        subscription: str,
        client: ResourceManagementClient,
        type_filter: str,
        resource_group_name: str,
    ) -> list[GenericResourceExpanded]:
        """List the workspaces in one scoped resource group.

        `list_with_rg_scope` logs and skips a resource group whose listing
        fails, so the subscription is recorded here before the error reaches it.
        A resource group that no longer exists is not a failed lookup.

        Args:
            subscription: Subscription ID the resource group belongs to.
            client: Resource management client of that subscription.
            type_filter: ARM filter that selects workspaces.
            resource_group_name: Resource group to list.

        Returns:
            The workspaces in the resource group.
        """
        try:
            return list(
                client.resources.list_by_resource_group(
                    resource_group_name=resource_group_name, filter=type_filter
                )
            )
        except ResourceNotFoundError:
            raise
        except Exception:
            self.workspaces_lookup_failed.add(subscription)
            raise

    @staticmethod
    def _to_workspace(resource: GenericResource) -> "Workspace":
        """Map a workspace read through the generic ARM API to the Prowler model.

        A workspace without `publicNetworkAccess` counts as publicly
        accessible, as in the Azure Policy definition for this setting.

        Args:
            resource: The workspace as returned by `resources.get_by_id`.

        Returns:
            The mapped `Workspace`.
        """
        properties = resource.properties or {}
        return Workspace(
            id=resource.id,
            name=resource.name,
            location=resource.location,
            kind=resource.kind or "",
            tags=resource.tags or {},
            public_network_access=(
                (properties.get("publicNetworkAccess") or "").lower() != "disabled"
            ),
            private_endpoint_connection_statuses=MachineLearning._private_endpoint_statuses(
                properties
            ),
            hub_resource_id=properties.get("hubResourceId") or None,
        )

    @staticmethod
    def _private_endpoint_statuses(properties: dict) -> list[str]:
        """Get the connection status of each private endpoint on a workspace.

        Args:
            properties: The workspace `properties` returned by the ARM API.

        Returns:
            One status (`Approved`, `Pending`, `Rejected`, `Disconnected` or
            `Timeout`) per connection that reports one.
        """
        statuses = []
        for connection in properties.get("privateEndpointConnections") or []:
            state = (connection.get("properties") or {}).get(
                "privateLinkServiceConnectionState"
            ) or {}
            if state.get("status"):
                statuses.append(state["status"])
        return statuses


class Workspace(BaseModel):
    """Azure Machine Learning workspace, AI Foundry hub or hub-based project."""

    id: str
    name: str
    location: str
    kind: str
    tags: dict = {}
    public_network_access: bool
    private_endpoint_connection_statuses: list[str] = []
    # Set on hub-based projects, which are reached through their hub's
    # private endpoint.
    hub_resource_id: Optional[str] = None
