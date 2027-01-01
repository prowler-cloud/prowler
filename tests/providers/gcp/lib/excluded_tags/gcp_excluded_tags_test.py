from types import SimpleNamespace
from unittest import mock

from prowler.lib.scan_filters.excluded_tags import ExcludedTag
from prowler.providers.gcp.lib.excluded_tags.excluded_tags import (
    READ_MASK,
    GcpExcludedResources,
    build_filter,
    get_label_query,
    get_labelled_resource,
    locations_overlap,
)

PROJECT = "my-project"
INSTANCE_TYPE = "compute.googleapis.com/Instance"
INSTANCE = {
    "name": f"//compute.googleapis.com/projects/{PROJECT}/zones/us-central1-a/instances/sandbox-vm",
    "assetType": INSTANCE_TYPE,
    "location": "us-central1-a",
    "displayName": "sandbox-vm",
    "labels": {"env": "sandbox"},
    "versionedResources": [{"resource": {"id": "1234567890", "name": "sandbox-vm"}}],
}
BUCKET_TYPE = "storage.googleapis.com/Bucket"
BUCKET = {
    "name": "//storage.googleapis.com/ignored-bucket",
    "assetType": BUCKET_TYPE,
    "location": "us",
    "displayName": "ignored-bucket",
    "labels": {"prowler-ignore": "true"},
}
# Returned by a token match on "sandbox" but its value is not exactly "sandbox"
NEAR_MATCH = {
    "name": f"//compute.googleapis.com/projects/{PROJECT}/global/networks/sandbox-old",
    "assetType": "compute.googleapis.com/Network",
    "location": "global",
    "displayName": "sandbox-old",
    "labels": {"env": "sandbox-old"},
}


def finding(
    resource_id="",
    resource_name="",
    project_id=PROJECT,
    resource_type=INSTANCE_TYPE,
    location="",
):
    return SimpleNamespace(
        resource_id=resource_id,
        resource_name=resource_name,
        project_id=project_id,
        location=location,
        check_metadata=SimpleNamespace(ResourceType=resource_type),
    )


class TestGetLabelQuery:
    def test_key_and_value(self):
        assert get_label_query(ExcludedTag("env", "dev")) == 'labels.env:"dev"'

    def test_key_only(self):
        assert get_label_query(ExcludedTag("env")) == "labels.env:*"

    def test_quotes_are_escaped(self):
        assert get_label_query(ExcludedTag("env", 'a"b')) == 'labels.env:"a\\"b"'


class TestGetLabelledResource:
    def test_all_identifiers(self):
        resource = get_labelled_resource(INSTANCE)
        assert resource.asset_type == INSTANCE_TYPE
        assert resource.location == "us-central1-a"
        assert resource.full_name == INSTANCE["name"]
        assert resource.resource_ids == {"1234567890"}
        assert resource.short_names == {"sandbox-vm"}

    def test_without_versioned_resources(self):
        resource = get_labelled_resource(BUCKET)
        assert resource.resource_ids == set()
        assert resource.short_names == {"ignored-bucket"}


class TestLocationsOverlap:
    def test_same(self):
        assert locations_overlap("us-central1-a", "US-CENTRAL1-A")

    def test_zone_in_region(self):
        assert locations_overlap("us-central1", "us-central1-a")

    def test_global_or_unknown(self):
        assert locations_overlap("global", "us-central1-a")
        assert locations_overlap("", "us-central1-a")

    def test_different(self):
        assert not locations_overlap("us-central1-a", "us-central1-b")
        assert not locations_overlap("us-central1", "europe-west1")


class TestGcpExcludedResources:
    excluded = GcpExcludedResources(
        [],
        {PROJECT: [get_labelled_resource(INSTANCE), get_labelled_resource(BUCKET)]},
    )

    def test_resource_count(self):
        assert self.excluded.resource_count == 2

    def test_match_by_numeric_id(self):
        assert self.excluded.is_excluded(finding(resource_id="1234567890"))

    def test_match_by_full_name(self):
        assert self.excluded.is_excluded(
            finding(resource_id=INSTANCE["name"], resource_type="")
        )

    def test_match_by_name(self):
        assert self.excluded.is_excluded(
            finding(resource_name="sandbox-vm", location="us-central1-a")
        )

    def test_match_by_name_without_numeric_ids(self):
        assert self.excluded.is_excluded(
            finding(
                resource_id="ignored-bucket",
                resource_name="ignored-bucket",
                resource_type=BUCKET_TYPE,
                location="US",
            )
        )

    def test_same_name_in_other_project(self):
        assert not self.excluded.is_excluded(
            finding(resource_name="sandbox-vm", project_id="other-project")
        )

    def test_same_name_with_other_numeric_id(self):
        # Another instance called sandbox-vm, without the label
        assert not self.excluded.is_excluded(
            finding(resource_id="999", resource_name="sandbox-vm")
        )

    def test_same_name_in_other_zone(self):
        assert not self.excluded.is_excluded(
            finding(resource_name="sandbox-vm", location="us-central1-b")
        )

    def test_same_name_of_other_type(self):
        # e.g. the "default" network when only a VM called "default" is labelled
        assert not self.excluded.is_excluded(
            finding(
                resource_id="sandbox-vm",
                resource_name="sandbox-vm",
                resource_type="compute.googleapis.com/Network",
            )
        )

    def test_same_name_of_unknown_type(self):
        assert not self.excluded.is_excluded(
            finding(resource_name="sandbox-vm", resource_type="")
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
        assert excluded.is_excluded(
            finding(resource_id="ignored-bucket", resource_type=BUCKET_TYPE)
        )
        # Exact value check drops the token-only match
        assert not excluded.is_excluded(
            finding(
                resource_name="sandbox-old",
                resource_type="compute.googleapis.com/Network",
            )
        )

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
