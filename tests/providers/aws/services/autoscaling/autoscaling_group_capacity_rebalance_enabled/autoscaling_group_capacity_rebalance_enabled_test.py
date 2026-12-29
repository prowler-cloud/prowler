from unittest import mock

import pytest
from boto3 import client
from moto import mock_aws

from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

GROUP_NAME = "my-autoscaling-group"


def create_launch_template(market_options: dict | None = None) -> dict:
    """Create a launch template whose default version is On-Demand.

    Args:
        market_options: InstanceMarketOptions of a second version, if any.

    Returns:
        The launch template as an Auto Scaling group refers to it.
    """
    ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
    data = {"ImageId": "ami-12c6146b", "InstanceType": "t3.micro"}
    template_id = ec2_client.create_launch_template(
        LaunchTemplateName="test", LaunchTemplateData=data
    )["LaunchTemplate"]["LaunchTemplateId"]
    if market_options:
        ec2_client.create_launch_template_version(
            LaunchTemplateId=template_id,
            LaunchTemplateData={**data, "InstanceMarketOptions": market_options},
        )
    return {"LaunchTemplateId": template_id, "Version": "$Latest"}


def launch_configuration(**kwargs) -> dict:
    client("autoscaling", region_name=AWS_REGION_US_EAST_1).create_launch_configuration(
        LaunchConfigurationName="test",
        ImageId="ami-12c6146b",
        InstanceType="t1.micro",
        **kwargs,
    )
    return {"LaunchConfigurationName": "test"}


def mixed_instances_policy(distribution: dict) -> dict:
    return {
        "MixedInstancesPolicy": {
            "LaunchTemplate": {"LaunchTemplateSpecification": create_launch_template()},
            "InstancesDistribution": distribution,
        }
    }


def create_group(**kwargs) -> str:
    autoscaling_client = client("autoscaling", region_name=AWS_REGION_US_EAST_1)
    autoscaling_client.create_auto_scaling_group(
        AutoScalingGroupName=GROUP_NAME,
        MinSize=0,
        MaxSize=0,
        DesiredCapacity=0,
        AvailabilityZones=["us-east-1a"],
        **kwargs,
    )
    return autoscaling_client.describe_auto_scaling_groups(
        AutoScalingGroupNames=[GROUP_NAME]
    )["AutoScalingGroups"][0]["AutoScalingGroupARN"]


def run_check(audit_resources: list | None = None) -> list:
    from prowler.providers.aws.services.autoscaling.autoscaling_service import (
        AutoScaling,
    )

    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    aws_provider._audit_resources = audit_resources or []

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(
            "prowler.providers.aws.services.autoscaling.autoscaling_group_capacity_rebalance_enabled.autoscaling_group_capacity_rebalance_enabled.autoscaling_client",
            new=AutoScaling(aws_provider),
        ),
    ):
        from prowler.providers.aws.services.autoscaling.autoscaling_group_capacity_rebalance_enabled.autoscaling_group_capacity_rebalance_enabled import (
            autoscaling_group_capacity_rebalance_enabled,
        )

        return autoscaling_group_capacity_rebalance_enabled().execute()


class Test_autoscaling_group_capacity_rebalance_enabled:
    @mock_aws
    def test_no_autoscaling(self):
        assert run_check() == []

    @pytest.mark.parametrize(
        "capacity_rebalance, status, status_extended",
        [
            (
                True,
                "PASS",
                f"Autoscaling group {GROUP_NAME} has capacity rebalance enabled.",
            ),
            (
                False,
                "FAIL",
                f"Autoscaling group {GROUP_NAME} does not have capacity rebalance enabled.",
            ),
        ],
    )
    @mock_aws
    def test_mixed_instances_policy_with_spot(
        self, capacity_rebalance, status, status_extended
    ):
        group_arn = create_group(
            CapacityRebalance=capacity_rebalance,
            **mixed_instances_policy({"OnDemandPercentageAboveBaseCapacity": 25}),
        )

        result = run_check()

        assert len(result) == 1
        assert result[0].status == status
        assert result[0].status_extended == status_extended
        assert result[0].resource_id == GROUP_NAME
        assert result[0].resource_arn == group_arn
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_tags == []

    @mock_aws
    def test_launch_template_with_spot(self):
        group_arn = create_group(
            LaunchTemplate=create_launch_template({"MarketType": "spot"})
        )

        # The launch template is found although only the group is scanned
        result = run_check(audit_resources=[group_arn])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    @mock_aws
    def test_launch_template_that_cannot_be_read(self):
        launch_template = create_launch_template({"MarketType": "spot"})
        create_group(LaunchTemplate=launch_template)
        client("ec2", region_name=AWS_REGION_US_EAST_1).delete_launch_template(
            LaunchTemplateId=launch_template["LaunchTemplateId"]
        )

        assert run_check() == []

    @mock_aws
    def test_launch_template_uses_the_version_of_the_group(self):
        launch_template = create_launch_template({"MarketType": "spot"})
        create_group(LaunchTemplate={**launch_template, "Version": "$Default"})

        assert run_check() == []

    @mock_aws
    def test_launch_configuration_with_spot(self):
        create_group(**launch_configuration(SpotPrice="0.05"))

        result = run_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"

    @mock_aws
    def test_on_demand_launch_configuration_with_load_balancers(self):
        vpc_id = client("ec2", region_name=AWS_REGION_US_EAST_1).create_vpc(
            CidrBlock="10.0.0.0/16"
        )["Vpc"]["VpcId"]
        target_group_arn = client(
            "elbv2", region_name=AWS_REGION_US_EAST_1
        ).create_target_group(
            Name="my-target-group", Protocol="HTTP", Port=80, VpcId=vpc_id
        )[
            "TargetGroups"
        ][
            0
        ][
            "TargetGroupArn"
        ]
        create_group(
            LoadBalancerNames=["my-load-balancer"],
            TargetGroupARNs=[target_group_arn],
            **launch_configuration(),
        )

        assert run_check() == []

    @pytest.mark.parametrize(
        "distribution", [{}, {"OnDemandPercentageAboveBaseCapacity": 100}]
    )
    @mock_aws
    def test_on_demand_mixed_instances_policy(self, distribution):
        create_group(**mixed_instances_policy(distribution))

        assert run_check() == []
