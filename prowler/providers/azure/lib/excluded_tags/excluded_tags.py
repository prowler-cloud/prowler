from typing import Any

from azure.mgmt.resource import ResourceManagementClient

from prowler.lib.logger import logger
from prowler.lib.scan_filters.excluded_tags import ExcludedResourcesFilter, ExcludedTag


class AzureExcludedResources(ExcludedResourcesFilter):
    """Excludes Azure findings for tagged resources and their child resources.

    Azure resource IDs are case-insensitive, so they are compared in lower case.
    A finding on a child resource (e.g. .../storageAccounts/x/blobServices/default)
    is excluded when its parent resource carries the tag. Azure tag names are
    case-insensitive too, so collected tags are matched without regard to key case.
    """

    ignore_key_case = True

    def __init__(self, tags: list[ExcludedTag], resource_ids: set[str]):
        """Initialize the filter.

        Args:
            tags: The excluded tags given with --excluded-tags.
            resource_ids: IDs of the resources the lookup found with those tags.
        """
        super().__init__(tags)
        self.resource_ids = {resource_id.lower() for resource_id in resource_ids}

    @property
    def resource_count(self) -> int:
        """Number of tagged resources found by the lookup."""
        return len(self.resource_ids)

    def is_excluded_resource(self, finding: Any) -> bool:
        """Return True if the finding's resource, or a parent of it, was found."""
        resource_id = (getattr(finding, "resource_id", "") or "").lower().rstrip("/")
        if not resource_id:
            return False
        if resource_id in self.resource_ids:
            return True
        # Check every parent path: /subscriptions/s/resourceGroups/rg/providers/...
        position = resource_id.rfind("/")
        while position > 0:
            if resource_id[:position] in self.resource_ids:
                return True
            position = resource_id.rfind("/", 0, position)
        return False


def escape_odata(value: str) -> str:
    """Escape a string literal for an OData $filter."""
    return value.replace("'", "''")


def get_tag_filter(tag: ExcludedTag) -> str:
    """Build the Resource Manager $filter for one tag."""
    tag_filter = f"tagName eq '{escape_odata(tag.key)}'"
    if tag.value is not None:
        tag_filter += f" and tagValue eq '{escape_odata(tag.value)}'"
    return tag_filter


def get_excluded_resource_ids(provider: Any, tags: list[ExcludedTag]) -> set[str]:
    """Return the IDs of the resources that carry any of the tags.

    Queries every audited subscription, one query per tag, since exclusion is ORed.

    Args:
        provider: The Azure provider. identity.subscriptions maps each
            subscription ID to its display name.
        tags: The excluded tags given with --excluded-tags.

    Returns:
        The IDs of the matching resources.
    """
    resource_ids = set()
    region_config = provider.region_config
    for subscription_id, subscription_name in provider.identity.subscriptions.items():
        try:
            client = ResourceManagementClient(
                credential=provider.session,
                subscription_id=subscription_id,
                base_url=region_config.base_url,
                credential_scopes=region_config.credential_scopes,
            )
        except Exception as error:
            logger.error(
                f"Subscription {subscription_name} -- {error.__class__.__name__}"
                f"[{error.__traceback__.tb_lineno}]: {error}"
            )
            continue
        for tag in tags:
            try:
                for resource in client.resources.list(filter=get_tag_filter(tag)):
                    resource_ids.add(resource.id)
            except Exception as error:
                logger.error(
                    f"Subscription {subscription_name} -- {error.__class__.__name__}"
                    f"[{error.__traceback__.tb_lineno}]: {error}"
                )
    return resource_ids


def build_filter(provider: Any, tags: list[ExcludedTag]) -> AzureExcludedResources:
    """Look up the tagged resources and return the Azure filter for them."""
    return AzureExcludedResources(tags, get_excluded_resource_ids(provider, tags))
