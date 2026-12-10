from types import SimpleNamespace
from unittest import mock

from prowler.lib.scan_filters.excluded_tags import ExcludedTag
from prowler.providers.gcp.lib.excluded_tags.excluded_tags import (
    READ_MASK,
    GcpExcludedResources,
    build_filter,
    get_label_query,
    get_resource_identifiers,
)

PROJECT = "my-project"
INSTANCE = {
    "name": f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/sandbox-vm",
    "displayName": "sandbox-vm",
    "labels": {"env": "sandbox"},
    "versionedResources": [{"resource": {"id": "1234567890", "name": "sandbox-vm"}}],
}
BUCKET = {
    "name": "//storage.googleapis.com/ignored-bucket",
    "displayName": "ignored-bucket",
    "labels": {"prowler-ignore": "true"},
}
# Returned by a token match on "sandbox" but its value is not exactly "sandbox"
NEAR_MATCH = {
    "name": f"//compute.googleapis.com/projects/{PROJECT}/global/networks/sandbox-old",
    "displayName": "sandbox-old",
    "labels": {"env": "sandbox-old"},
}


def finding(resource_id="", resource_name="", project_id=PROJECT):
    return SimpleNamespace(
        resource_id=resource_id, resource_name=resource_name, project_id=project_id
    )


class TestGetLabelQuery:
    def test_key_and_value(self):
        assert get_label_query(ExcludedTag("env", "dev")) == 'labels.env:"dev"'

    def test_key_only(self):
        assert get_label_query(ExcludedTag("env")) == "labels.env:*"

    def test_quotes_are_escaped(self):
        assert get_label_query(ExcludedTag("env", 'a"b')) == 'labels.env:"a\\"b"'


class TestGetResourceIdentifiers:
    def test_all_identifiers(self):
        assert get_resource_identifiers(INSTANCE) == {
            INSTANCE["name"],
            "sandbox-vm",
            "1234567890",
        }

    def test_without_versioned_resources(self):
        assert get_resource_identifiers(BUCKET) == {BUCKET["name"], "ignored-bucket"}


class TestGcpExcludedResources:
    excluded = GcpExcludedResources(
        [], {PROJECT: {"1234567890", "sandbox-vm"}}, resource_count=1
    )

    def test_match_by_numeric_id(self):
        assert self.excluded.is_excluded(finding(resource_id="1234567890"))

    def test_match_by_name(self):
        assert self.excluded.is_excluded(finding(resource_name="sandbox-vm"))

    def test_same_name_in_other_project(self):
        assert not self.excluded.is_excluded(
            finding(resource_name="sandbox-vm", project_id="other-project")
        )

    def test_no_match(self):
        assert not self.excluded.is_excluded(finding("999", "prod-vm"))


class TestBuildFilter:
    def test_searches_each_label_in_each_project(self):
        responses = {
            (PROJECT, 'labels.env:"sandbox"'): {"results": [INSTANCE, NEAR_MATCH]},
            (PROJECT, "labels.prowler-ignore:*"): {"results": [BUCKET]},
        }
        calls = []

        def search(**kwargs):
            project = kwargs["scope"].split("/", 1)[1]
            query = kwargs["query"]
            assert kwargs["readMask"] == READ_MASK
            assert kwargs["pageSize"] == 500
            calls.append((project, query))
            request = mock.MagicMock()
            request.execute.return_value = responses.get((project, query), {})
            return request

        cloudasset = mock.MagicMock()
        cloudasset.v1.return_value.searchAllResources.side_effect = search
        cloudasset.v1.return_value.searchAllResources_next.return_value = None
        provider = SimpleNamespace(
            session=mock.sentinel.credentials, project_ids=[PROJECT, "empty-project"]
        )

        with mock.patch(
            "prowler.providers.gcp.lib.excluded_tags.excluded_tags.discovery.build",
            return_value=cloudasset,
        ) as build:
            excluded = build_filter(
                provider,
                [ExcludedTag("env", "sandbox"), ExcludedTag("prowler-ignore")],
            )

        build.assert_called_once_with(
            "cloudasset", "v1", credentials=mock.sentinel.credentials
        )
        assert len(calls) == 4
        assert excluded.resource_count == 2
        assert excluded.is_excluded(finding(resource_id="1234567890"))
        assert excluded.is_excluded(finding(resource_id="ignored-bucket"))
        # Exact value check drops the token-only match
        assert not excluded.is_excluded(finding(resource_name="sandbox-old"))

    def test_api_error_is_logged_not_raised(self):
        cloudasset = mock.MagicMock()
        cloudasset.v1.return_value.searchAllResources.return_value.execute.side_effect = Exception(
            "Cloud Asset API has not been used in project"
        )
        provider = SimpleNamespace(session=None, project_ids=[PROJECT])
        with mock.patch(
            "prowler.providers.gcp.lib.excluded_tags.excluded_tags.discovery.build",
            return_value=cloudasset,
        ):
            excluded = build_filter(provider, [ExcludedTag("env", "sandbox")])

        assert excluded.resource_count == 0
