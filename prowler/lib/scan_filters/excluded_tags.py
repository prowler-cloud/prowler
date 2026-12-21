from argparse import ArgumentTypeError
from importlib import import_module
from typing import Any, NamedTuple, Optional

from prowler.lib.logger import logger
from prowler.lib.outputs.utils import unroll_tags

# Providers that implement prowler.providers.<provider>.lib.excluded_tags.excluded_tags
EXCLUDED_TAGS_SUPPORTED_PROVIDERS = ("aws", "azure", "gcp")


class ExcludedTag(NamedTuple):
    """A tag (AWS, Azure) or label (GCP) used to exclude resources from the scan.

    value is None when only the key was given, which matches any value.
    """

    key: str
    value: Optional[str] = None

    def __str__(self) -> str:
        """Return the tag as given on the command line: Key=Value or Key."""
        return self.key if self.value is None else f"{self.key}={self.value}"

    def matches(self, tags: dict, ignore_key_case: bool = False) -> bool:
        """Return True if the given {key: value} tags contain this tag.

        Args:
            tags: The resource tags or labels as a {key: value} dict.
            ignore_key_case: Compare keys without regard to case (Azure tag
                names are case-insensitive). Values are always compared exactly.

        Returns:
            True if a key matches and, when a value was given, its value too.
        """
        if not tags:
            return False
        if ignore_key_case:
            key = self.key.lower()
            values = [value for name, value in tags.items() if str(name).lower() == key]
        elif self.key in tags:
            values = [tags[self.key]]
        else:
            values = []
        if not values:
            return False
        return self.value is None or self.value in values


def parse_excluded_tag(tag: str) -> ExcludedTag:
    """argparse type for --excluded-tags: "Key=Value" or "Key".

    Only the first "=" separates key and value, so values may contain "=".
    """
    key, separator, value = tag.partition("=")
    # Keep the key as given: tag keys may legitimately contain spaces
    if not key.strip():
        raise ArgumentTypeError(
            f"Invalid tag '{tag}': expected Key=Value or Key (e.g. Environment=sandbox)"
        )
    return ExcludedTag(key=key, value=value if separator else None)


def add_excluded_tags_argument(parser: Any, tag_name: str = "tags") -> None:
    """Add the --excluded-tags argument to a provider parser.

    Args:
        parser: The provider's argparse subparser.
        tag_name: How the provider calls tags in the help text, e.g. "GCP labels".
    """
    group = parser.add_argument_group("Excluded Tags")
    group.add_argument(
        "--excluded-tag",
        "--excluded-tags",
        dest="excluded_tags",
        nargs="+",
        type=parse_excluded_tag,
        default=None,
        metavar="KEY[=VALUE]",
        help=(
            f"Do not report findings for resources with any of these {tag_name} "
            "(Key=Value, or Key alone to match any value), "
            "e.g. Environment=sandbox prowler-ignore"
        ),
    )


class ExcludedResourcesFilter:
    """Base class for the provider-specific filters built from --excluded-tags.

    A finding is excluded when the tags Prowler collected for its resource match,
    or when the provider lookup found its resource. The first needs no extra
    permission; the second covers services whose checks do not collect tags.

    Attributes:
        tags: The excluded tags given with --excluded-tags.
        ignore_key_case: Whether tag keys are compared without regard to case.
    """

    ignore_key_case = False

    def __init__(self, tags: list[ExcludedTag]):
        """Initialize the filter.

        Args:
            tags: The excluded tags given with --excluded-tags.
        """
        self.tags = tags

    @property
    def resource_count(self) -> int:
        """Number of tagged resources found by the provider lookup."""
        raise NotImplementedError

    def is_excluded(self, finding: Any) -> bool:
        """Return True if the finding's resource carries an excluded tag.

        Args:
            finding: A check finding (Check_Report subclass).

        Returns:
            True if the finding must be left out of the results.
        """
        return self.has_excluded_tag(finding) or self.is_excluded_resource(finding)

    def has_excluded_tag(self, finding: Any) -> bool:
        """Return True if the finding's own resource tags match an excluded tag."""
        try:
            resource_tags = unroll_tags(getattr(finding, "resource_tags", None))
        except Exception:
            return False
        return any(
            tag.matches(resource_tags, ignore_key_case=self.ignore_key_case)
            for tag in self.tags
        )

    def is_excluded_resource(self, finding: Any) -> bool:
        """Return True if the provider lookup found the finding's resource."""
        raise NotImplementedError


def build_excluded_resources_filter(
    provider: Any, tags: list[ExcludedTag]
) -> Optional[ExcludedResourcesFilter]:
    """Look up the resources carrying any of the tags and return a filter for them.

    Returns None when no tags are given. Raises if the provider is not supported.
    """
    if not tags:
        return None
    if provider.type not in EXCLUDED_TAGS_SUPPORTED_PROVIDERS:
        raise ValueError(
            f"--excluded-tags is not supported for the {provider.type} provider"
        )
    module = import_module(
        f"prowler.providers.{provider.type}.lib.excluded_tags.excluded_tags"
    )
    excluded_filter = module.build_filter(provider, tags)
    logger.info(
        f"Excluded tags {[str(tag) for tag in tags]} matched "
        f"{excluded_filter.resource_count} resources"
    )
    return excluded_filter


def apply_excluded_resources_filter(
    findings: list, excluded_filter: Optional[ExcludedResourcesFilter]
) -> list:
    """Drop the findings whose resource is excluded.

    Anything other than an ExcludedResourcesFilter (e.g. None, or the attribute
    of a mocked provider) leaves the findings unchanged.
    """
    if not isinstance(excluded_filter, ExcludedResourcesFilter) or not findings:
        return findings
    return [finding for finding in findings if not excluded_filter.is_excluded(finding)]
