from unittest import mock

import botocore
import pytest
from boto3 import client
from moto import mock_aws

from prowler.providers.aws.services.ec2.ec2_service import EC2
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    AWS_REGION_US_EAST_1_AZA,
    mocked_api_response,
    set_mocked_aws_provider,
)


class Test_ec2_ebs_completed_snapshot_coverage:
    @pytest.mark.parametrize(
        "snapshot_states,expected_status",
        [
            pytest.param(["error"], "FAIL", id="failed"),
            pytest.param(["pending"], "FAIL", id="pending"),
            pytest.param(["recoverable"], "FAIL", id="recoverable"),
            pytest.param(["recovering"], "FAIL", id="recovering"),
            pytest.param(["completed"], "PASS", id="completed"),
            pytest.param(["completed", "error"], "PASS", id="completed-before-failed"),
            pytest.param(["error", "completed"], "PASS", id="completed-after-failed"),
            pytest.param([None], None, id="missing-state"),
            pytest.param(["unrecognized"], None, id="unknown-state"),
            pytest.param([None, "completed"], "PASS", id="completed-after-missing"),
            pytest.param(["completed", None], "PASS", id="completed-before-missing"),
        ],
    )
    @mock_aws
    def test_volume_backup_coverage(
        self, monkeypatch, snapshot_states, expected_status
    ):
        monkeypatch.setenv("MOTO_EC2_LOAD_DEFAULT_AMIS", "false")
        ec2 = client("ec2", region_name=AWS_REGION_US_EAST_1)
        volume_id = ec2.create_volume(
            Size=8, AvailabilityZone=AWS_REGION_US_EAST_1_AZA
        )["VolumeId"]
        snapshot_ids = [
            ec2.create_snapshot(VolumeId=volume_id)["SnapshotId"]
            for _ in snapshot_states
        ]
        make_api_call = botocore.client.BaseClient._make_api_call

        def describe_snapshot_states(api_client, operation_name, parameters):
            response = make_api_call(api_client, operation_name, parameters)
            if operation_name == "DescribeSnapshots":
                snapshots = {
                    snapshot["SnapshotId"]: snapshot
                    for snapshot in response["Snapshots"]
                }
                response["Snapshots"] = [
                    snapshots[snapshot_id] for snapshot_id in snapshot_ids
                ]
                for snapshot, state in zip(response["Snapshots"], snapshot_states):
                    if state is None:
                        snapshot.pop("State")
                    else:
                        snapshot["State"] = state
                response.pop("ResponseMetadata", None)
                return mocked_api_response("ec2", operation_name, response)
            return response

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        with (
            mock.patch(
                "botocore.client.BaseClient._make_api_call",
                new=describe_snapshot_states,
            ),
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
        ):
            ec2_service = EC2(aws_provider)
            with mock.patch(
                "prowler.providers.aws.services.ec2.ec2_ebs_volume_snapshots_exists.ec2_ebs_volume_snapshots_exists.ec2_client",
                new=ec2_service,
            ):
                from prowler.providers.aws.services.ec2.ec2_ebs_volume_snapshots_exists.ec2_ebs_volume_snapshots_exists import (
                    ec2_ebs_volume_snapshots_exists,
                )

                findings = ec2_ebs_volume_snapshots_exists().execute()

        assert set(snapshot_ids) <= {snapshot.id for snapshot in ec2_service.snapshots}
        if expected_status is None:
            assert findings == []
            return
        assert len(findings) == 1
        assert findings[0].resource_id == volume_id
        assert findings[0].resource_arn == (
            f"arn:aws:ec2:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:volume/{volume_id}"
        )
        assert findings[0].region == AWS_REGION_US_EAST_1
        assert findings[0].status == expected_status
