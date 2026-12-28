from re import search
from unittest import mock

from prowler.providers.gcp.services.dns.dns_service import Policy
from tests.providers.gcp.gcp_fixtures import GCP_PROJECT_ID, set_mocked_gcp_provider


class Test_compute_network_dns_logging_enabled:
    def test_compute_no_networks(self):
        compute_client = mock.MagicMock()
        compute_client.project_ids = [GCP_PROJECT_ID]
        compute_client.networks = []
        compute_client.region = "global"

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_gcp_provider(),
            ),
            mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.compute_client",
                new=compute_client,
            ),
        ):
            from prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled import (
                compute_network_dns_logging_enabled,
            )

            check = compute_network_dns_logging_enabled()
            result = check.execute()
            assert len(result) == 0

    def test_one_compliant_network(self):
        from prowler.providers.gcp.services.compute.compute_service import Network

        network = Network(
            name="test", id="test_id", project_id=GCP_PROJECT_ID, subnet_mode="auto"
        )

        compute_client = mock.MagicMock()
        compute_client.project_ids = [GCP_PROJECT_ID]
        compute_client.networks = [network]
        compute_client.region = "global"

        policy = Policy(
            name="test",
            id="test_id",
            logging=True,
            networks=[(GCP_PROJECT_ID, "test")],
            project_id=GCP_PROJECT_ID,
        )

        dns_client = mock.MagicMock()
        dns_client.project_ids = [GCP_PROJECT_ID]
        dns_client.policies = [policy]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_gcp_provider(),
            ),
            mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.compute_client",
                new=compute_client,
            ),
        ):
            with mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.dns_client",
                new=dns_client,
            ):
                from prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled import (
                    compute_network_dns_logging_enabled,
                )

                check = compute_network_dns_logging_enabled()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert search(
                    "has DNS logging enabled",
                    result[0].status_extended,
                )
                assert result[0].resource_id == network.id
                assert result[0].resource_name == network.name
                assert result[0].project_id == GCP_PROJECT_ID
                assert result[0].location == compute_client.region

    def test_cross_project_same_name_networks(self):
        from prowler.providers.gcp.services.compute.compute_service import Network

        other_project_id = "other-project-id"

        # Same network name in two projects: only the second project has a
        # DNS logging policy, so the first network must still FAIL.
        network_no_policy = Network(
            name="default",
            id="network_a_id",
            project_id=GCP_PROJECT_ID,
            subnet_mode="auto",
        )
        network_with_policy = Network(
            name="default",
            id="network_b_id",
            project_id=other_project_id,
            subnet_mode="auto",
        )

        compute_client = mock.MagicMock()
        compute_client.project_ids = [GCP_PROJECT_ID, other_project_id]
        compute_client.networks = [network_no_policy, network_with_policy]
        compute_client.region = "global"

        policy = Policy(
            name="test",
            id="test_id",
            logging=True,
            networks=[(other_project_id, "default")],
            project_id=other_project_id,
        )

        dns_client = mock.MagicMock()
        dns_client.project_ids = [GCP_PROJECT_ID, other_project_id]
        dns_client.policies = [policy]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_gcp_provider(),
            ),
            mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.compute_client",
                new=compute_client,
            ),
        ):
            with mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.dns_client",
                new=dns_client,
            ):
                from prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled import (
                    compute_network_dns_logging_enabled,
                )

                check = compute_network_dns_logging_enabled()
                result = check.execute()

                assert len(result) == 2
                by_project = {finding.project_id: finding for finding in result}

                assert by_project[GCP_PROJECT_ID].status == "FAIL"
                assert search(
                    "does not have DNS logging enabled",
                    by_project[GCP_PROJECT_ID].status_extended,
                )
                assert by_project[GCP_PROJECT_ID].resource_id == network_no_policy.id

                assert by_project[other_project_id].status == "PASS"
                assert search(
                    "has DNS logging enabled",
                    by_project[other_project_id].status_extended,
                )
                assert (
                    by_project[other_project_id].resource_id == network_with_policy.id
                )

    def test_cross_project_policy_attachment(self):
        from prowler.providers.gcp.services.compute.compute_service import Network

        policy_owner_project_id = "policy-owner-project-id"

        # A Cloud DNS policy can be attached to a network in another
        # project. The logging policy owned by policy_owner_project_id is
        # attached to GCP_PROJECT_ID's "default" network only, so that
        # network must PASS and the policy owner's own "default" network,
        # which has no logging policy attached, must FAIL.
        network_with_logging = Network(
            name="default",
            id="network_a_id",
            project_id=GCP_PROJECT_ID,
            subnet_mode="auto",
        )
        network_without_logging = Network(
            name="default",
            id="network_p_id",
            project_id=policy_owner_project_id,
            subnet_mode="auto",
        )

        compute_client = mock.MagicMock()
        compute_client.project_ids = [GCP_PROJECT_ID, policy_owner_project_id]
        compute_client.networks = [network_with_logging, network_without_logging]
        compute_client.region = "global"

        policy = Policy(
            name="test",
            id="test_id",
            logging=True,
            networks=[(GCP_PROJECT_ID, "default")],
            project_id=policy_owner_project_id,
        )

        dns_client = mock.MagicMock()
        dns_client.project_ids = [GCP_PROJECT_ID, policy_owner_project_id]
        dns_client.policies = [policy]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_gcp_provider(),
            ),
            mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.compute_client",
                new=compute_client,
            ),
        ):
            with mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.dns_client",
                new=dns_client,
            ):
                from prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled import (
                    compute_network_dns_logging_enabled,
                )

                check = compute_network_dns_logging_enabled()
                result = check.execute()

                assert len(result) == 2
                by_project = {finding.project_id: finding for finding in result}

                assert by_project[GCP_PROJECT_ID].status == "PASS"
                assert search(
                    "has DNS logging enabled",
                    by_project[GCP_PROJECT_ID].status_extended,
                )
                assert by_project[GCP_PROJECT_ID].resource_id == network_with_logging.id

                assert by_project[policy_owner_project_id].status == "FAIL"
                assert search(
                    "does not have DNS logging enabled",
                    by_project[policy_owner_project_id].status_extended,
                )
                assert (
                    by_project[policy_owner_project_id].resource_id
                    == network_without_logging.id
                )

    def test_one_uncompliant_network(self):
        from prowler.providers.gcp.services.compute.compute_service import Network

        network = Network(
            name="test", id="test_id", project_id=GCP_PROJECT_ID, subnet_mode="auto"
        )

        compute_client = mock.MagicMock()
        compute_client.project_ids = [GCP_PROJECT_ID]
        compute_client.networks = [network]
        compute_client.region = "global"

        policy = Policy(
            name="test",
            id="test_id",
            logging=False,
            networks=[(GCP_PROJECT_ID, "test")],
            project_id=GCP_PROJECT_ID,
        )

        dns_client = mock.MagicMock()
        dns_client.project_ids = [GCP_PROJECT_ID]
        dns_client.policies = [policy]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_gcp_provider(),
            ),
            mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.compute_client",
                new=compute_client,
            ),
        ):
            with mock.patch(
                "prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled.dns_client",
                new=dns_client,
            ):
                from prowler.providers.gcp.services.compute.compute_network_dns_logging_enabled.compute_network_dns_logging_enabled import (
                    compute_network_dns_logging_enabled,
                )

                check = compute_network_dns_logging_enabled()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert search(
                    "does not have DNS logging enabled",
                    result[0].status_extended,
                )
                assert result[0].resource_id == network.id
                assert result[0].resource_name == network.name
                assert result[0].project_id == GCP_PROJECT_ID
                assert result[0].location == compute_client.region
