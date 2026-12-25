from unittest import mock

import pytest
from moto import mock_aws

from prowler.providers.aws.services.eks.eks_service import EKSCluster
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CLUSTER_NAME = "cluster_test"
CLUSTER_ARN = (
    f"arn:aws:eks:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:cluster/{CLUSTER_NAME}"
)


class Test_eks_cluster_uses_a_supported_version:
    @staticmethod
    def _execute(clusters, audit_config, version_statuses):
        eks_client = mock.MagicMock()
        eks_client.clusters = clusters
        eks_client.audit_config = audit_config
        eks_client.get_cluster_version_statuses.return_value = version_statuses

        with (
            # Other EKS suites still mock the EKS constructor at first import.
            # Keep the shared singleton mocked if this suite imports it first.
            mock.patch(
                "prowler.providers.aws.services.eks.eks_service.EKS",
                new=mock.MagicMock,
            ),
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider([AWS_REGION_EU_WEST_1]),
            ),
            mock.patch(
                "prowler.providers.aws.services.eks.eks_cluster_uses_a_supported_version.eks_cluster_uses_a_supported_version.eks_client",
                new=eks_client,
            ),
        ):
            from prowler.providers.aws.services.eks.eks_cluster_uses_a_supported_version.eks_cluster_uses_a_supported_version import (
                eks_cluster_uses_a_supported_version,
            )

            findings = eks_cluster_uses_a_supported_version().execute()
            if audit_config.get("eks_cluster_oldest_version_supported"):
                eks_client.get_cluster_version_statuses.assert_not_called()
            else:
                eks_client.get_cluster_version_statuses.assert_called_once_with()
            return findings

    @mock_aws
    def test_no_clusters(self):
        assert self._execute([], {}, {}) == []

    @pytest.mark.parametrize(
        "version, support_status, expected_status, expected_message",
        [
            ("1.28", "UNSUPPORTED", "FAIL", "is no longer supported by AWS."),
            ("1.35", "STANDARD_SUPPORT", "PASS", "is in standard support."),
            ("1.34", "EXTENDED_SUPPORT", "PASS", "is in extended support."),
        ],
    )
    @mock_aws
    def test_current_support_status(
        self, version, support_status, expected_status, expected_message
    ):
        cluster = EKSCluster(
            name=CLUSTER_NAME,
            version=version,
            arn=CLUSTER_ARN,
            region=AWS_REGION_EU_WEST_1,
        )

        result = self._execute(
            [cluster], {}, {AWS_REGION_EU_WEST_1: {version: support_status}}
        )

        assert len(result) == 1
        assert result[0].status == expected_status
        assert (
            result[0].status_extended
            == f"EKS cluster {CLUSTER_NAME} is using version {version} that {expected_message}"
        )
        assert result[0].resource_id == CLUSTER_NAME
        assert result[0].resource_arn == CLUSTER_ARN
        assert result[0].resource_tags == []
        assert result[0].region == AWS_REGION_EU_WEST_1

    @pytest.mark.parametrize(
        "version, expected_status",
        [
            ("0.22", "FAIL"),
            ("1.22", "FAIL"),
            ("1.28", "PASS"),
            ("1.29", "PASS"),
            ("1.30", "PASS"),
        ],
    )
    @mock_aws
    def test_custom_minimum_version(self, version, expected_status):
        cluster = EKSCluster(
            name=CLUSTER_NAME,
            version=version,
            arn=CLUSTER_ARN,
            region=AWS_REGION_EU_WEST_1,
        )

        result = self._execute(
            [cluster], {"eks_cluster_oldest_version_supported": "1.28"}, {}
        )

        assert len(result) == 1
        assert result[0].status == expected_status
        if expected_status == "PASS":
            assert (
                result[0].status_extended
                == f"EKS cluster {CLUSTER_NAME} is using version {version} that meets the configured minimum version 1.28."
            )
        else:
            assert (
                result[0].status_extended
                == f"EKS cluster {CLUSTER_NAME} is using version {version}. It should be at or above the configured minimum version 1.28."
            )
        assert result[0].resource_id == CLUSTER_NAME
        assert result[0].resource_arn == CLUSTER_ARN
        assert result[0].resource_tags == []
        assert result[0].region == AWS_REGION_EU_WEST_1

    @pytest.mark.parametrize(
        "version, version_statuses",
        [
            (None, {}),
            ("1.35", {}),
            ("1.35", {AWS_REGION_EU_WEST_1: {}}),
            ("1.35", {AWS_REGION_EU_WEST_1: {"1.35": "UNKNOWN"}}),
            ("1.35", {AWS_REGION_US_EAST_1: {"1.35": "STANDARD_SUPPORT"}}),
        ],
    )
    @mock_aws
    def test_support_status_unavailable(self, version, version_statuses):
        cluster = EKSCluster(
            name=CLUSTER_NAME,
            version=version,
            arn=CLUSTER_ARN,
            region=AWS_REGION_EU_WEST_1,
        )

        assert self._execute([cluster], {}, version_statuses) == []

    @mock_aws
    def test_clusters_in_different_regions(self):
        other_arn = CLUSTER_ARN.replace(AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1)
        clusters = [
            EKSCluster(
                name=CLUSTER_NAME,
                version="1.35",
                arn=CLUSTER_ARN,
                region=AWS_REGION_EU_WEST_1,
            ),
            EKSCluster(
                name=CLUSTER_NAME,
                version="1.35",
                arn=other_arn,
                region=AWS_REGION_US_EAST_1,
            ),
        ]

        result = self._execute(
            clusters, {}, {AWS_REGION_US_EAST_1: {"1.35": "STANDARD_SUPPORT"}}
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_arn == other_arn
        assert result[0].region == AWS_REGION_US_EAST_1
