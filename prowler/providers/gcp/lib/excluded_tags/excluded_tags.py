from typing import Any, NamedTuple

from googleapiclient import discovery

from prowler.lib.logger import logger
from prowler.lib.scan_filters.excluded_tags import ExcludedResourcesFilter, ExcludedTag

READ_MASK = "name,assetType,location,displayName,labels,versionedResources"

# Locations that do not narrow down where a resource is
GLOBAL_LOCATIONS = ("", "global")


class LabelledResource(NamedTuple):
    """A resource found by the Cloud Asset search, with every identifier Prowler
    may use for it.

    Attributes:
        asset_type: Cloud Asset type, e.g. compute.googleapis.com/Instance.
        location: Zone, region, multi-region or "global".
        full_name: Full resource name, e.g. //compute.googleapis.com/projects/...
        resource_ids: Numeric IDs, which identify the resource unambiguously.
        short_names: Last path segment and display name, which do not.
    """

    asset_type: str
    location: str
    full_name: str
    resource_ids: frozenset
    short_names: frozenset


def locations_overlap(first: str, second: str) -> bool:
    """Return True unless the two locations are known to be different places.

    A zone is in its region: us-central1-a overlaps us-central1.
    """
    first, second = (first or "").lower(), (second or "").lower()
    if first in GLOBAL_LOCATIONS or second in GLOBAL_LOCATIONS or first == second:
        return True
    return first.startswith(f"{second}-") or second.startswith(f"{first}-")


class GcpExcludedResources(ExcludedResourcesFilter):
    """Excludes GCP findings for resources that carry an excluded label.

    Prowler's GCP checks identify a resource by its numeric ID, its short name or
    its full name, depending on the service. A finding is excluded when, in the
    finding's project:

    - its resource_id or resource_name is the full name of a labelled resource; or
    - it has the same resource type, and its numeric ID matches; or
    - it has the same resource type and an overlapping location, its short name
      matches, and it has no numeric ID that points to a different resource.

    A short name alone never excludes a finding of another or unknown type, so a
    labelled VM called "default" does not hide the "default" network.
    """

    def __init__(
        self,
        tags: list[ExcludedTag],
        resources_by_project: dict[str, list[LabelledResource]],
    ):
        """Initialize the filter.

        Args:
            tags: The excluded tags given with --excluded-tags.
            resources_by_project: The labelled resources found in each project.
        """
        super().__init__(tags)
        self.resources_by_project = resources_by_project

    @property
    def resource_count(self) -> int:
        """Number of labelled resources found by the lookup."""
        return len(
            {
                resource.full_name
                for resources in self.resources_by_project.values()
                for resource in resources
            }
        )

    def is_excluded_resource(self, finding: Any) -> bool:
        """Return True if the finding's resource is one the lookup found."""
        resources = self.resources_by_project.get(getattr(finding, "project_id", ""))
        if not resources:
            return False
        resource_id = str(getattr(finding, "resource_id", "") or "")
        resource_name = str(getattr(finding, "resource_name", "") or "")
        values = {value for value in (resource_id, resource_name) if value}
        if not values:
            return False
        resource_type = getattr(
            getattr(finding, "check_metadata", None), "ResourceType", ""
        )
        location = str(getattr(finding, "location", "") or "")
        for resource in resources:
            if resource.full_name in values:
                return True
            if resource_type != resource.asset_type:
                continue
            if values & resource.resource_ids:
                return True
            if resource_id.isdigit() and resource.resource_ids:
                # The finding has a numeric ID and it is another resource's
                continue
            if values & resource.short_names and locations_overlap(
                location, resource.location
            ):
                return True
        return False


def get_label_query(tag: ExcludedTag) -> str:
    """Build the Cloud Asset search query for one label.

    The ":" operator is a token match, so results are checked again for an
    exact value with ExcludedTag.matches.
    """
    if tag.value is None:
        return f"labels.{tag.key}:*"
    escaped_value = tag.value.replace("\\", "\\\\").replace('"', '\\"')
    return f'labels.{tag.key}:"{escaped_value}"'


def get_labelled_resource(resource: dict) -> LabelledResource:
    """Build a LabelledResource from a Cloud Asset search result."""
    name = resource.get("name", "")
    short_names = set()
    if name:
        short_names.add(name.rstrip("/").rsplit("/", 1)[-1])
    if resource.get("displayName"):
        short_names.add(resource["displayName"])
    resource_ids = {
        str(versioned.get("resource", {}).get("id"))
        for versioned in resource.get("versionedResources", [])
        if versioned.get("resource", {}).get("id")
    }
    return LabelledResource(
        asset_type=resource.get("assetType", ""),
        location=resource.get("location", ""),
        full_name=name,
        resource_ids=frozenset(resource_ids),
        short_names=frozenset(short_names),
    )


def build_filter(provider: Any, tags: list[ExcludedTag]) -> GcpExcludedResources:
    """Search every audited project for resources with any of the labels.

    Args:
        provider: The GCP provider.
        tags: The excluded labels given with --excluded-tags.

    Returns:
        The GCP filter for the labelled resources.
    """
    resources_by_project: dict[str, list[LabelledResource]] = {}
    client = discovery.build("cloudasset", "v1", credentials=provider.session)
    for project_id in provider.project_ids:
        for tag in tags:
            try:
                request = client.v1().searchAllResources(
                    scope=f"projects/{project_id}",
                    query=get_label_query(tag),
                    readMask=READ_MASK,
                    pageSize=500,
                )
                while request is not None:
                    response = request.execute()
                    for resource in response.get("results", []):
                        if not tag.matches(resource.get("labels", {})):
                            continue
                        resources_by_project.setdefault(project_id, []).append(
                            get_labelled_resource(resource)
                        )
                    request = client.v1().searchAllResources_next(request, response)
            except Exception as error:
                logger.error(
                    f"Project {project_id} -- {error.__class__.__name__}"
                    f"[{error.__traceback__.tb_lineno}]: {error}"
                )
    return GcpExcludedResources(tags, resources_by_project)
