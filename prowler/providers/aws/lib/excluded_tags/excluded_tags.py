from typing import Any

from botocore.exceptions import ClientError

from prowler.lib.logger import logger
from prowler.lib.scan_filters.excluded_tags import ExcludedResourcesFilter, ExcludedTag


class AwsExcludedResources(ExcludedResourcesFilter):
    """Excludes AWS findings whose resource ARN carries an excluded tag."""

    def __init__(self, tags: list[ExcludedTag], resource_arns: set[str]):
        super().__init__(tags)
        self.resource_arns = resource_arns

    @property
    def resource_count(self) -> int:
        return len(self.resource_arns)

    def is_excluded_resource(self, finding: Any) -> bool:
        arn = getattr(finding, "resource_arn", "")
        return bool(arn) and arn in self.resource_arns


def get_tag_filter(tag: ExcludedTag) -> dict:
    """Build a Resource Groups Tagging API TagFilter for one tag."""
    if tag.value is None:
        return {"Key": tag.key}
    return {"Key": tag.key, "Values": [tag.value]}


def get_excluded_resource_arns(provider: Any, tags: list[ExcludedTag]) -> set[str]:
    """Return the ARNs of the resources that carry any of the tags.

    Uses the Resource Groups Tagging API in every audited region. One query per
    tag, because the API ANDs the filters of a single request and exclusion is ORed.
    """
    resource_arns = set()
    regional_clients = provider.generate_regional_clients("resourcegroupstaggingapi")
    for regional_client in (regional_clients or {}).values():
        for tag in tags:
            try:
                paginator = regional_client.get_paginator("get_resources")
                for page in paginator.paginate(TagFilters=[get_tag_filter(tag)]):
                    for resource in page.get("ResourceTagMappingList", []):
                        resource_arns.add(resource["ResourceARN"])
            except ClientError as error:
                if (
                    error.response.get("Error", {})
                    .get("Code", "")
                    .startswith("AccessDenied")
                ):
                    # Same identity everywhere, so the other regions would fail too
                    logger.warning(
                        "tag:GetResources is not allowed, so --excluded-tags will "
                        "only use the tags Prowler collects for each resource"
                    )
                    return resource_arns
                logger.error(
                    f"{regional_client.region} -- {error.__class__.__name__}"
                    f"[{error.__traceback__.tb_lineno}]: {error}"
                )
            except Exception as error:
                logger.error(
                    f"{regional_client.region} -- {error.__class__.__name__}"
                    f"[{error.__traceback__.tb_lineno}]: {error}"
                )
    return resource_arns


def build_filter(provider: Any, tags: list[ExcludedTag]) -> AwsExcludedResources:
    return AwsExcludedResources(tags, get_excluded_resource_arns(provider, tags))
