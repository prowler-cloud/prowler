from types import SimpleNamespace
from unittest import mock

from prowler.lib.scan_filters.excluded_tags import ExcludedTag
from prowler.providers.azure.lib.excluded_tags.excluded_tags import (
    AzureExcludedResources,
    build_filter,
    get_tag_filter,
)

SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000000"
RG = f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/rg"
STORAGE_ACCOUNT_ID = f"{RG}/providers/Microsoft.Storage/storageAccounts/sandbox"
VM_ID = f"{RG}/providers/Microsoft.Compute/virtualMachines/ignored"


def finding(resource_id: str):
    return SimpleNamespace(resource_id=resource_id)


class TestGetTagFilter:
    def test_key_and_value(self):
        assert (
            get_tag_filter(ExcludedTag("env", "dev"))
            == "tagName eq 'env' and tagValue eq 'dev'"
        )

    def test_key_only(self):
        assert get_tag_filter(ExcludedTag("env")) == "tagName eq 'env'"

    def test_quotes_are_escaped(self):
        assert (
            get_tag_filter(ExcludedTag("owner", "O'Brien"))
            == "tagName eq 'owner' and tagValue eq 'O''Brien'"
        )


class TestAzureExcludedResources:
    excluded = AzureExcludedResources([], {STORAGE_ACCOUNT_ID})

    def test_exact_id(self):
        assert self.excluded.is_excluded(finding(STORAGE_ACCOUNT_ID))

    def test_ids_are_case_insensitive(self):
        assert self.excluded.is_excluded(finding(STORAGE_ACCOUNT_ID.upper()))

    def test_child_resource_of_tagged_resource(self):
        assert self.excluded.is_excluded(
            finding(f"{STORAGE_ACCOUNT_ID}/blobServices/default/containers/logs")
        )

    def test_resource_with_same_prefix_is_not_excluded(self):
        assert not self.excluded.is_excluded(finding(f"{STORAGE_ACCOUNT_ID}-logs"))

    def test_parent_of_tagged_resource_is_not_excluded(self):
        assert not self.excluded.is_excluded(finding(RG))

    def test_collected_tag_key_is_case_insensitive(self):
        tagged = SimpleNamespace(resource_id="", resource_tags=[{"Env": "sandbox"}])
        assert AzureExcludedResources(
            [ExcludedTag("env", "sandbox")], set()
        ).is_excluded(tagged)

    def test_empty_id(self):
        assert not self.excluded.is_excluded(finding(""))
        assert not self.excluded.is_excluded(finding(None))


class TestBuildFilter:
    def test_queries_each_tag_in_each_subscription(self):
        provider = SimpleNamespace(
            session=mock.sentinel.credential,
            identity=SimpleNamespace(
                subscriptions={SUBSCRIPTION_ID: "sub-a", "other": "sub-b"}
            ),
            region_config=SimpleNamespace(
                base_url="https://management.azure.com",
                credential_scopes=["https://management.azure.com/.default"],
            ),
        )
        results = {
            (SUBSCRIPTION_ID, "tagName eq 'env' and tagValue eq 'sandbox'"): [
                SimpleNamespace(id=STORAGE_ACCOUNT_ID)
            ],
            (SUBSCRIPTION_ID, "tagName eq 'prowler-ignore'"): [
                SimpleNamespace(id=VM_ID)
            ],
        }

        def make_client(**kwargs):
            subscription_id = kwargs["subscription_id"]
            assert kwargs["credential"] is mock.sentinel.credential
            assert kwargs["base_url"] == "https://management.azure.com"
            assert kwargs["credential_scopes"] == [
                "https://management.azure.com/.default"
            ]
            resources = mock.MagicMock()
            resources.list.side_effect = lambda filter: results.get(
                (subscription_id, filter), []
            )
            return SimpleNamespace(resources=resources)

        with mock.patch(
            "prowler.providers.azure.lib.excluded_tags.excluded_tags.ResourceManagementClient",
            side_effect=make_client,
        ) as client:
            excluded = build_filter(
                provider,
                [ExcludedTag("env", "sandbox"), ExcludedTag("prowler-ignore")],
            )

        assert client.call_count == 2
        assert [call.kwargs["subscription_id"] for call in client.call_args_list] == [
            SUBSCRIPTION_ID,
            "other",
        ]
        assert excluded.resource_count == 2
        assert excluded.is_excluded(finding(STORAGE_ACCOUNT_ID))
        assert excluded.is_excluded(finding(VM_ID))

    def test_api_error_is_logged_not_raised(self):
        provider = SimpleNamespace(
            session=None,
            identity=SimpleNamespace(subscriptions={SUBSCRIPTION_ID: "sub-a"}),
            region_config=SimpleNamespace(base_url="", credential_scopes=[]),
        )
        failing_client = mock.MagicMock()
        failing_client.resources.list.side_effect = Exception("AuthorizationFailed")
        with mock.patch(
            "prowler.providers.azure.lib.excluded_tags.excluded_tags.ResourceManagementClient",
            return_value=failing_client,
        ):
            excluded = build_filter(provider, [ExcludedTag("env", "sandbox")])

        assert excluded.resource_count == 0
