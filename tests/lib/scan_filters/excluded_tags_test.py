import sys
from argparse import ArgumentTypeError
from types import SimpleNamespace
from unittest import mock

import pytest

from prowler.lib.check.check import execute
from prowler.lib.cli.parser import ProwlerArgumentParser
from prowler.lib.scan_filters.excluded_tags import (
    ExcludedResourcesFilter,
    ExcludedTag,
    apply_excluded_resources_filter,
    build_excluded_resources_filter,
    parse_excluded_tag,
)


class ExcludeByIdFilter(ExcludedResourcesFilter):
    def __init__(self, ids):
        super().__init__([ExcludedTag("env", "sandbox")])
        self.ids = ids

    @property
    def resource_count(self):
        return len(self.ids)

    def is_excluded_resource(self, finding):
        return finding.resource_id in self.ids


class TestParseExcludedTag:
    def test_key_and_value(self):
        assert parse_excluded_tag("Environment=sandbox") == ExcludedTag(
            "Environment", "sandbox"
        )

    def test_key_only_matches_any_value(self):
        assert parse_excluded_tag("prowler-ignore") == ExcludedTag(
            "prowler-ignore", None
        )

    def test_empty_value_is_kept(self):
        assert parse_excluded_tag("Owner=") == ExcludedTag("Owner", "")

    def test_value_with_equals_sign(self):
        assert parse_excluded_tag("query=a=b") == ExcludedTag("query", "a=b")

    def test_value_with_spaces(self):
        assert parse_excluded_tag("Owner=John Doe") == ExcludedTag("Owner", "John Doe")

    def test_key_whitespace_is_kept(self):
        assert parse_excluded_tag("Environment =sandbox") == ExcludedTag(
            "Environment ", "sandbox"
        )

    @pytest.mark.parametrize("tag", ["", "=value", "  =value"])
    def test_missing_key_is_rejected(self, tag):
        with pytest.raises(ArgumentTypeError):
            parse_excluded_tag(tag)

    def test_str(self):
        assert str(ExcludedTag("env", "dev")) == "env=dev"
        assert str(ExcludedTag("env")) == "env"


class TestExcludedTagMatches:
    def test_exact_value(self):
        assert ExcludedTag("env", "dev").matches({"env": "dev", "team": "a"})

    def test_other_value(self):
        assert not ExcludedTag("env", "dev").matches({"env": "prod"})

    def test_value_is_case_sensitive(self):
        assert not ExcludedTag("env", "dev").matches({"env": "Dev"})

    def test_key_only(self):
        assert ExcludedTag("env").matches({"env": "anything"})

    def test_missing_key(self):
        assert not ExcludedTag("env").matches({"team": "a"})

    def test_no_tags(self):
        assert not ExcludedTag("env").matches({})
        assert not ExcludedTag("env").matches(None)

    def test_key_is_case_sensitive_by_default(self):
        assert not ExcludedTag("env").matches({"Env": "dev"})

    def test_ignore_key_case(self):
        assert ExcludedTag("env", "dev").matches({"Env": "dev"}, ignore_key_case=True)
        assert not ExcludedTag("env", "dev").matches(
            {"Env": "Dev"}, ignore_key_case=True
        )


class TestApplyExcludedResourcesFilter:
    def test_drops_excluded_findings(self):
        findings = [SimpleNamespace(resource_id="a"), SimpleNamespace(resource_id="b")]
        result = apply_excluded_resources_filter(findings, ExcludeByIdFilter({"a"}))
        assert [finding.resource_id for finding in result] == ["b"]

    def test_without_filter_keeps_everything(self):
        findings = [SimpleNamespace(resource_id="a")]
        assert apply_excluded_resources_filter(findings, None) is findings

    def test_non_filter_object_keeps_everything(self):
        findings = [SimpleNamespace(resource_id="a")]
        assert apply_excluded_resources_filter(findings, mock.MagicMock()) is findings


class TestFindingTags:
    """Findings are excluded by their own tags even when the lookup found nothing."""

    excluded = ExcludeByIdFilter(set())

    @pytest.mark.parametrize(
        "resource_tags",
        [
            [{"Key": "env", "Value": "sandbox"}],  # AWS
            [{"key": "env", "value": "sandbox"}],
            {"env": "sandbox", "team": "a"},  # Azure
            [{"env": "sandbox"}],
        ],
    )
    def test_matching_tags(self, resource_tags):
        assert self.excluded.is_excluded(
            SimpleNamespace(resource_id="x", resource_tags=resource_tags)
        )

    @pytest.mark.parametrize(
        "resource_tags",
        [[{"Key": "env", "Value": "prod"}], [], None, [{}], {"team": "sandbox"}],
    )
    def test_other_tags(self, resource_tags):
        assert not self.excluded.is_excluded(
            SimpleNamespace(resource_id="x", resource_tags=resource_tags)
        )

    def test_missing_attribute(self):
        assert not self.excluded.is_excluded(SimpleNamespace(resource_id="x"))


class TestBuildExcludedResourcesFilter:
    def test_no_tags_returns_none(self):
        assert build_excluded_resources_filter(SimpleNamespace(type="aws"), []) is None

    def test_unsupported_provider(self):
        with pytest.raises(ValueError):
            build_excluded_resources_filter(
                SimpleNamespace(type="kubernetes"), [ExcludedTag("env")]
            )

    def test_dispatches_to_provider_module(self):
        expected = ExcludeByIdFilter({"a"})
        with mock.patch(
            "prowler.providers.azure.lib.excluded_tags.excluded_tags.build_filter",
            return_value=expected,
        ) as build_filter:
            provider = SimpleNamespace(type="azure")
            tags = [ExcludedTag("env", "dev")]
            assert build_excluded_resources_filter(provider, tags) is expected
            build_filter.assert_called_once_with(provider, tags)


class TestExcludedTagsArgument:
    def parse(self, arguments):
        with mock.patch.object(sys, "argv", ["prowler"] + arguments):
            return ProwlerArgumentParser().parse()

    @pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
    def test_supported_providers(self, provider):
        args = self.parse([provider, "--excluded-tags", "env=dev", "prowler-ignore"])
        assert args.excluded_tags == [
            ExcludedTag("env", "dev"),
            ExcludedTag("prowler-ignore", None),
        ]

    def test_singular_alias(self):
        args = self.parse(["aws", "--excluded-tag", "env=dev"])
        assert args.excluded_tags == [ExcludedTag("env", "dev")]

    def test_default_is_none(self):
        assert self.parse(["aws"]).excluded_tags is None

    def test_combined_with_resource_tags(self):
        args = self.parse(
            ["aws", "--resource-tags", "team=a", "--excluded-tags", "env=sandbox"]
        )
        assert args.resource_tag == ["team=a"]
        assert args.excluded_tags == [ExcludedTag("env", "sandbox")]

    def test_not_available_for_kubernetes(self):
        with pytest.raises(SystemExit):
            self.parse(["kubernetes", "--excluded-tags", "env=dev"])


class TestExecuteAppliesExcludedTags:
    def test_excluded_findings_are_dropped(self):
        findings = [SimpleNamespace(resource_id="a"), SimpleNamespace(resource_id="b")]
        check = mock.MagicMock(CheckID="test_check")
        check.execute.return_value = findings
        provider = SimpleNamespace(
            type="aws",
            mutelist=SimpleNamespace(mutelist={}),
            excluded_resources_filter=ExcludeByIdFilter({"b"}),
        )

        result = execute(check, provider, None, SimpleNamespace(status=[]))

        assert [finding.resource_id for finding in result] == ["a"]

    def test_without_filter_nothing_is_dropped(self):
        findings = [SimpleNamespace(resource_id="a")]
        check = mock.MagicMock(CheckID="test_check")
        check.execute.return_value = findings
        provider = SimpleNamespace(type="aws", mutelist=SimpleNamespace(mutelist={}))

        assert execute(check, provider, None, SimpleNamespace(status=[])) == findings
