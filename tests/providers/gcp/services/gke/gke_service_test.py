from unittest.mock import MagicMock, patch

from prowler.providers.gcp.services.gke.gke_service import GKE, Location
from tests.providers.gcp.gcp_fixtures import (
    GCP_PROJECT_ID,
    mock_api_client,
    mock_is_api_active,
    set_mocked_gcp_provider,
)


class TestGKEService:
    def test_service(self):
        with (
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                new=mock_is_api_active,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__generate_client__",
                new=mock_api_client,
            ),
        ):
            gke_client = GKE(set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID]))
            assert gke_client.service == "container"
            assert gke_client.project_ids == [GCP_PROJECT_ID]

            assert len(gke_client.locations) == 1
            assert gke_client.locations[0].name == "eu-west1"
            assert gke_client.locations[0].project_id == GCP_PROJECT_ID

            assert len(gke_client.clusters) == 2
            assert gke_client.clusters["cluster1_id"].name == "cluster1"
            assert gke_client.clusters["cluster1_id"].id.__class__.__name__ == "str"
            assert gke_client.clusters["cluster1_id"].project_id == GCP_PROJECT_ID
            assert gke_client.clusters["cluster1_id"].location == "eu-west1"
            assert (
                gke_client.clusters["cluster1_id"].service_account == "service_account1"
            )
            assert len(gke_client.clusters["cluster1_id"].node_pools) == 1
            assert gke_client.clusters["cluster1_id"].node_pools[0].name == "node_pool1"
            assert gke_client.clusters["cluster1_id"].node_pools[0].locations == [
                "cluster1_location1"
            ]
            assert (
                gke_client.clusters["cluster1_id"].node_pools[0].service_account
                == "service_account1"
            )
            assert gke_client.clusters["cluster2_id"].name == "cluster2"
            assert gke_client.clusters["cluster2_id"].id.__class__.__name__ == "str"
            assert gke_client.clusters["cluster2_id"].project_id == GCP_PROJECT_ID
            assert gke_client.clusters["cluster2_id"].location == "eu-west1"
            assert (
                gke_client.clusters["cluster2_id"].service_account == "service_account2"
            )
            assert len(gke_client.clusters["cluster2_id"].node_pools) == 2
            assert gke_client.clusters["cluster2_id"].node_pools[0].name == "node_pool2"
            assert gke_client.clusters["cluster2_id"].node_pools[0].locations == [
                "cluster2_location1"
            ]
            assert (
                gke_client.clusters["cluster2_id"].node_pools[0].service_account
                == "service_account2"
            )
            assert gke_client.clusters["cluster2_id"].node_pools[1].name == "node_pool3"
            assert gke_client.clusters["cluster2_id"].node_pools[1].locations == [
                "cluster2_location2"
            ]
            assert (
                gke_client.clusters["cluster2_id"].node_pools[1].service_account
                == "service_account3"
            )

    def test_cluster_without_node_pools_keeps_the_rest_of_the_location(self):
        gke = GKE.__new__(GKE)
        gke.region = "global"
        gke.clusters = {}
        gke.client = MagicMock()
        gke.client.projects().locations().clusters().list().execute.return_value = {
            "clusters": [
                {
                    "name": "empty",
                    "id": "empty_id",
                    "location": "eu-west1",
                    "nodeConfig": {"serviceAccount": "default"},
                },
                {"name": "bare", "id": "bare_id", "location": "eu-west1"},
                {
                    "name": "regular",
                    "id": "regular_id",
                    "location": "eu-west1",
                    "nodeConfig": {"serviceAccount": "custom"},
                    "nodePools": [
                        {
                            "name": "pool",
                            "locations": ["eu-west1-b"],
                            "config": {"serviceAccount": "custom"},
                        }
                    ],
                },
            ]
        }

        with patch.object(GKE, "__get_AuthorizedHttp_client__", create=True):
            gke._get_clusters(Location(name="eu-west1", project_id=GCP_PROJECT_ID))

        assert set(gke.clusters) == {"empty_id", "bare_id", "regular_id"}
        assert gke.clusters["empty_id"].node_pools == []
        assert gke.clusters["empty_id"].service_account == "default"
        assert gke.clusters["bare_id"].service_account == ""
        assert len(gke.clusters["regular_id"].node_pools) == 1
