from threading import Barrier
from unittest.mock import MagicMock, patch

from googleapiclient.errors import HttpError

from prowler.providers.gcp.services.cloudstorage.cloudstorage_service import (
    CloudStorage,
    RetentionPolicy,
)
from tests.providers.gcp.gcp_fixtures import (
    GCP_PROJECT_ID,
    mock_api_client,
    mock_is_api_active,
    set_mocked_gcp_provider,
)


class TestCloudStorageService:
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
            cloudstorage_client = CloudStorage(
                set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID])
            )
            assert cloudstorage_client.service == "storage"
            assert cloudstorage_client.project_ids == [GCP_PROJECT_ID]

            assert len(cloudstorage_client.buckets) == 2
            assert cloudstorage_client.buckets[0].name == "bucket1"
            assert cloudstorage_client.buckets[0].id.__class__.__name__ == "str"
            assert cloudstorage_client.buckets[0].region == "us"
            assert cloudstorage_client.buckets[0].uniform_bucket_level_access
            assert cloudstorage_client.buckets[0].public

            assert isinstance(
                cloudstorage_client.buckets[0].retention_policy, RetentionPolicy
            )
            assert (
                cloudstorage_client.buckets[0].retention_policy.retention_period == 10
            )
            assert cloudstorage_client.buckets[0].retention_policy.is_locked is False
            assert (
                cloudstorage_client.buckets[0].retention_policy.effective_time is None
            )
            assert cloudstorage_client.buckets[0].project_id == GCP_PROJECT_ID

            assert cloudstorage_client.buckets[1].name == "bucket2"
            assert cloudstorage_client.buckets[1].id.__class__.__name__ == "str"
            assert cloudstorage_client.buckets[1].region == "eu"
            assert not cloudstorage_client.buckets[1].uniform_bucket_level_access
            assert not cloudstorage_client.buckets[1].public
            assert cloudstorage_client.buckets[1].retention_policy is None
            assert cloudstorage_client.buckets[1].project_id == GCP_PROJECT_ID

    def test_vpc_service_controls_blocked(self):
        with (
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                new=mock_is_api_active,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__generate_client__",
            ) as mock_client,
        ):
            mock_resp = MagicMock()
            mock_resp.status = 403
            mock_resp.reason = "Forbidden"

            vpc_error = HttpError(
                resp=mock_resp,
                content=b'{"error": {"message": "Request is prohibited by organization\'s policy. vpcServiceControlsUniqueIdentifier: 12345"}}',
            )

            mock_buckets = MagicMock()
            mock_buckets.list.return_value.execute.side_effect = vpc_error
            mock_client.return_value.buckets.return_value = mock_buckets

            cloudstorage_client = CloudStorage(
                set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID])
            )

            assert (
                GCP_PROJECT_ID
                in cloudstorage_client.vpc_service_controls_protected_projects
            )
            assert len(cloudstorage_client.buckets) == 0

    def test_iam_policy_denied_on_one_bucket(self):
        with (
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                new=mock_is_api_active,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__generate_client__",
            ) as mock_client,
        ):
            mock_resp = MagicMock()
            mock_resp.status = 403
            mock_resp.reason = "Forbidden"
            denied = HttpError(
                resp=mock_resp,
                content=b'{"error": {"message": "caller does not have storage.buckets.getIamPolicy access"}}',
            )

            mock_buckets = MagicMock()
            mock_buckets.list.return_value.execute.return_value = {
                "items": [
                    {
                        "name": "denied",
                        "id": "denied",
                        "location": "US",
                        "iamConfiguration": {
                            "uniformBucketLevelAccess": {"enabled": True}
                        },
                    },
                    {
                        "name": "readable",
                        "id": "readable",
                        "location": "EU",
                        "iamConfiguration": {
                            "uniformBucketLevelAccess": {"enabled": False}
                        },
                    },
                ]
            }
            mock_buckets.list_next.return_value = None

            def get_iam_policy(bucket):
                request = MagicMock()
                if bucket == "denied":
                    request.execute.side_effect = denied
                else:
                    request.execute.return_value = {
                        "bindings": [{"members": ["allUsers"]}]
                    }
                return request

            mock_buckets.getIamPolicy = get_iam_policy
            mock_client.return_value.buckets.return_value = mock_buckets

            cloudstorage_client = CloudStorage(
                set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID])
            )

            assert len(cloudstorage_client.buckets) == 2
            assert cloudstorage_client.buckets[0].name == "denied"
            assert cloudstorage_client.buckets[0].public is None
            assert cloudstorage_client.buckets[0].uniform_bucket_level_access
            assert cloudstorage_client.buckets[1].name == "readable"
            assert cloudstorage_client.buckets[1].public
            assert not cloudstorage_client.vpc_service_controls_protected_projects

    def test_vpc_service_controls_blocked_on_bucket_iam_policy(self):
        with (
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                new=mock_is_api_active,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__generate_client__",
            ) as mock_client,
        ):
            mock_resp = MagicMock()
            mock_resp.status = 403
            mock_resp.reason = "Forbidden"
            vpc_error = HttpError(
                resp=mock_resp,
                content=b'{"error": {"message": "Request is prohibited by organization\'s policy. vpcServiceControlsUniqueIdentifier: 12345"}}',
            )

            mock_buckets = MagicMock()
            mock_buckets.list.return_value.execute.return_value = {
                "items": [
                    {
                        "name": "protected",
                        "id": "protected",
                        "location": "US",
                        "iamConfiguration": {
                            "uniformBucketLevelAccess": {"enabled": True}
                        },
                    }
                ]
            }
            mock_buckets.getIamPolicy.return_value.execute.side_effect = vpc_error
            mock_client.return_value.buckets.return_value = mock_buckets

            cloudstorage_client = CloudStorage(
                set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID])
            )

            assert (
                GCP_PROJECT_ID
                in cloudstorage_client.vpc_service_controls_protected_projects
            )
            assert len(cloudstorage_client.buckets) == 0

    def test_bucket_without_iam_configuration(self):
        with (
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                new=mock_is_api_active,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__generate_client__",
            ) as mock_client,
        ):
            mock_buckets = MagicMock()
            mock_buckets.list.return_value.execute.return_value = {
                "items": [
                    {"name": "legacy", "id": "legacy", "location": "US"},
                    {
                        "name": "modern",
                        "id": "modern",
                        "location": "EU",
                        "iamConfiguration": {
                            "uniformBucketLevelAccess": {"enabled": True}
                        },
                    },
                ]
            }
            mock_buckets.list_next.return_value = None
            mock_buckets.getIamPolicy.return_value.execute.return_value = {}
            mock_client.return_value.buckets.return_value = mock_buckets

            cloudstorage_client = CloudStorage(
                set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID])
            )

            assert len(cloudstorage_client.buckets) == 2
            assert cloudstorage_client.buckets[0].name == "legacy"
            assert not cloudstorage_client.buckets[0].uniform_bucket_level_access
            assert cloudstorage_client.buckets[1].name == "modern"
            assert cloudstorage_client.buckets[1].uniform_bucket_level_access

    def _buckets_client(self, names, get_iam_policy):
        client = MagicMock()
        client.buckets().list.return_value.execute.return_value = {
            "items": [{"name": n, "id": n, "location": "EU"} for n in names]
        }
        client.buckets().list_next.return_value = None
        client.buckets().getIamPolicy = get_iam_policy
        return client

    def _cloudstorage(self, client):
        with (
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                new=mock_is_api_active,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__generate_client__",
                return_value=client,
            ),
        ):
            return CloudStorage(set_mocked_gcp_provider(project_ids=[GCP_PROJECT_ID]))

    def test_iam_policies_are_read_in_parallel(self):
        names = [f"bucket{i}" for i in range(5)]
        # Each read waits for the others, so reading them one by one times out
        barrier = Barrier(len(names), timeout=5)
        http_clients = []

        def get_iam_policy(bucket):
            def execute(http=None, num_retries=0):
                http_clients.append(http)
                barrier.wait()
                members = ["allUsers"] if bucket == "bucket3" else ["user:a@b.com"]
                return {"bindings": [{"members": members}]}

            return MagicMock(execute=execute)

        cloudstorage_client = self._cloudstorage(
            self._buckets_client(names, get_iam_policy)
        )

        assert [bucket.name for bucket in cloudstorage_client.buckets] == names
        assert [bucket.public for bucket in cloudstorage_client.buckets] == [
            False,
            False,
            False,
            True,
            False,
        ]
        # httplib2 is not thread safe: each read needs its own client
        assert None not in http_clients
        assert len({id(http) for http in http_clients}) == len(names)
        # A stalled connection must not block the scan
        assert all(http.http.timeout == 60 for http in http_clients)

    def test_connection_error_on_one_bucket_keeps_the_rest(self):
        def get_iam_policy(bucket):
            request = MagicMock()
            if bucket == "timeout":
                request.execute.side_effect = TimeoutError("timed out")
            else:
                request.execute.return_value = {"bindings": []}
            return request

        cloudstorage_client = self._cloudstorage(
            self._buckets_client(["timeout", "readable"], get_iam_policy)
        )

        assert [(b.name, b.public) for b in cloudstorage_client.buckets] == [
            ("timeout", None),
            ("readable", False),
        ]
