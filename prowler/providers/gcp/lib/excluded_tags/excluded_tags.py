from typing import Any

from googleapiclient import discovery

from prowler.lib.logger import logger
from prowler.lib.scan_filters.excluded_tags import ExcludedResourcesFilter, ExcludedTag

READ_MASK = "name,displayName,labels,versionedResources"


class GcpExcludedResources(ExcludedResourcesFilter):
    """Excludes GCP findings for resources that carry an excluded label.

    Prowler's GCP checks identify a resource by its numeric ID, its short name or
    its full name, depending on the service. Every identifier of each labelled
    resource is kept per project, and a finding is excluded when its resource_id
    or resource_name matches one of them in the finding's project.
    """

    def __init__(
        self,
        tags: list[ExcludedTag],
        identifiers_by_project: dict[str, set[str]],
        resource_count: int = 0,
    ):
        super().__init__(tags)
        self.identifiers_by_project = identifiers_by_project
        self._resource_count = resource_count

    @property
    def resource_count(self) -> int:
        return self._resource_count

    def is_excluded_resource(self, finding: Any) -> bool:
        identifiers = self.identifiers_by_project.get(
            getattr(finding, "project_id", ""), set()
        )
        if not identifiers:
            return False
        for value in (
            getattr(finding, "resource_id", ""),
            getattr(finding, "resource_name", ""),
        ):
            if value and str(value) in identifiers:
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


def get_resource_identifiers(resource: dict) -> set[str]:
    """Return every identifier Prowler may use for a Cloud Asset search result."""
    identifiers = set()
    name = resource.get("name", "")
    if name:
        identifiers.add(name)
        identifiers.add(name.rstrip("/").rsplit("/", 1)[-1])
    if resource.get("displayName"):
        identifiers.add(resource["displayName"])
    for versioned_resource in resource.get("versionedResources", []):
        resource_id = versioned_resource.get("resource", {}).get("id")
        if resource_id:
            identifiers.add(str(resource_id))
    return identifiers


def build_filter(provider: Any, tags: list[ExcludedTag]) -> GcpExcludedResources:
    """Search every audited project for resources with any of the labels."""
    identifiers_by_project: dict[str, set[str]] = {}
    resource_names = set()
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
                        resource_names.add(resource.get("name", ""))
                        identifiers_by_project.setdefault(project_id, set()).update(
                            get_resource_identifiers(resource)
                        )
                    request = client.v1().searchAllResources_next(request, response)
            except Exception as error:
                logger.error(
                    f"Project {project_id} -- {error.__class__.__name__}"
                    f"[{error.__traceback__.tb_lineno}]: {error}"
                )
    return GcpExcludedResources(
        tags, identifiers_by_project, resource_count=len(resource_names)
    )
