from unittest import mock

import botocore
import pytest
from boto3 import client, resource
from botocore.exceptions import ClientError, ReadTimeoutError
from moto import mock_aws

from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_EU_WEST_1_AZA,
    AWS_REGION_EU_WEST_1_AZB,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

make_api_call = botocore.client.BaseClient._make_api_call


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "DescribeRules")


def mock_describe_rules_error(error, port):
    """Make DescribeRules fail for the listener that uses the given port."""

    def mock_make_api_call(self, operation_name, kwarg):
        if operation_name == "DescribeRules":
            listener = make_api_call(
                self, "DescribeListeners", {"ListenerArns": [kwarg["ListenerArn"]]}
            )["Listeners"][0]
            if listener["Port"] == port:
                raise error
        return make_api_call(self, operation_name, kwarg)

    return mock.patch(
        "botocore.client.BaseClient._make_api_call", new=mock_make_api_call
    )


class Test_elbv2_ssl_listeners:
    @mock_aws
    def test_elb_no_balancers(self):
        from prowler.providers.aws.services.elbv2.elbv2_service import ELBv2

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider(
                    [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                ),
            ),
            mock.patch(
                "prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners.elbv2_client",
                new=ELBv2(
                    set_mocked_aws_provider(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
                        create_default_organization=False,
                    )
                ),
            ),
        ):
            # Test Check
            from prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners import (
                elbv2_ssl_listeners,
            )

            check = elbv2_ssl_listeners()
            result = check.execute()

            assert len(result) == 0

    @mock_aws
    def test_elbv2_with_HTTP_listener(self):
        conn = client("elbv2", region_name=AWS_REGION_EU_WEST_1)
        ec2 = resource("ec2", region_name=AWS_REGION_EU_WEST_1)

        security_group = ec2.create_security_group(
            GroupName="a-security-group", Description="First One"
        )
        vpc = ec2.create_vpc(CidrBlock="172.28.7.0/24", InstanceTenancy="default")
        subnet1 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.192/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZA,
        )
        subnet2 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.0/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZB,
        )

        lb = conn.create_load_balancer(
            Name="my-lb",
            Subnets=[subnet1.id, subnet2.id],
            SecurityGroups=[security_group.id],
            Scheme="internal",
            Type="application",
        )["LoadBalancers"][0]

        response = conn.create_target_group(
            Name="a-target",
            Protocol="HTTP",
            Port=8080,
            VpcId=vpc.id,
            HealthCheckProtocol="HTTP",
            HealthCheckPort="8080",
            HealthCheckPath="/",
            HealthCheckIntervalSeconds=5,
            HealthCheckTimeoutSeconds=3,
            HealthyThresholdCount=5,
            UnhealthyThresholdCount=2,
            Matcher={"HttpCode": "200"},
        )
        target_group = response.get("TargetGroups")[0]
        target_group_arn = target_group["TargetGroupArn"]
        response = conn.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": target_group_arn}],
        )

        from prowler.providers.aws.services.elbv2.elbv2_service import ELBv2

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider(
                    [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                ),
            ),
            mock.patch(
                "prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners.elbv2_client",
                new=ELBv2(
                    set_mocked_aws_provider(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
                        create_default_organization=False,
                    )
                ),
            ),
        ):
            from prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners import (
                elbv2_ssl_listeners,
            )

            check = elbv2_ssl_listeners()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "ELBv2 ALB my-lb has non-encrypted listeners."
            )
            assert result[0].resource_id == "my-lb"
            assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_listener(self):
        conn = client("elbv2", region_name=AWS_REGION_EU_WEST_1)
        ec2 = resource("ec2", region_name=AWS_REGION_EU_WEST_1)

        security_group = ec2.create_security_group(
            GroupName="a-security-group", Description="First One"
        )
        vpc = ec2.create_vpc(CidrBlock="172.28.7.0/24", InstanceTenancy="default")
        subnet1 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.192/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZA,
        )
        subnet2 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.0/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZB,
        )

        lb = conn.create_load_balancer(
            Name="my-lb",
            Subnets=[subnet1.id, subnet2.id],
            SecurityGroups=[security_group.id],
            Scheme="internal",
        )["LoadBalancers"][0]

        response = conn.create_target_group(
            Name="a-target",
            Protocol="HTTP",
            Port=8080,
            VpcId=vpc.id,
            HealthCheckProtocol="HTTP",
            HealthCheckPort="8080",
            HealthCheckPath="/",
            HealthCheckIntervalSeconds=5,
            HealthCheckTimeoutSeconds=3,
            HealthyThresholdCount=5,
            UnhealthyThresholdCount=2,
            Matcher={"HttpCode": "200"},
        )
        target_group = response.get("TargetGroups")[0]
        target_group_arn = target_group["TargetGroupArn"]
        response = conn.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTPS",
            Port=443,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": target_group_arn}],
        )

        from prowler.providers.aws.services.elbv2.elbv2_service import ELBv2

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider(
                    [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                ),
            ),
            mock.patch(
                "prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners.elbv2_client",
                new=ELBv2(
                    set_mocked_aws_provider(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
                        create_default_organization=False,
                    )
                ),
            ),
        ):
            from prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners import (
                elbv2_ssl_listeners,
            )

            check = elbv2_ssl_listeners()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended == "ELBv2 ALB my-lb has HTTPS listeners only."
            )
            assert result[0].resource_id == "my-lb"
            assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_redirection(self):
        conn = client("elbv2", region_name=AWS_REGION_EU_WEST_1)
        ec2 = resource("ec2", region_name=AWS_REGION_EU_WEST_1)

        security_group = ec2.create_security_group(
            GroupName="a-security-group", Description="First One"
        )
        vpc = ec2.create_vpc(CidrBlock="172.28.7.0/24", InstanceTenancy="default")
        subnet1 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.192/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZA,
        )
        subnet2 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.0/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZB,
        )

        lb = conn.create_load_balancer(
            Name="my-lb",
            Subnets=[subnet1.id, subnet2.id],
            SecurityGroups=[security_group.id],
            Scheme="internal",
        )["LoadBalancers"][0]

        conn.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=80,
            DefaultActions=[
                {
                    "Type": "redirect",
                    "RedirectConfig": {
                        "Protocol": "HTTPS",
                        "Port": "443",
                        "StatusCode": "HTTP_301",
                    },
                }
            ],
        )

        from prowler.providers.aws.services.elbv2.elbv2_service import ELBv2

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider(
                    [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                ),
            ),
            mock.patch(
                "prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners.elbv2_client",
                new=ELBv2(
                    set_mocked_aws_provider(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
                        create_default_organization=False,
                    )
                ),
            ),
        ):
            from prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners import (
                elbv2_ssl_listeners,
            )

            check = elbv2_ssl_listeners()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "ELBv2 ALB my-lb has HTTP listener but it redirects to HTTPS."
            )
            assert result[0].resource_id == "my-lb"
            assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTP_listener_before_HTTPS_redirection(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        self._create_forward_listener(conn, lb, target_group_arn, port=8080)
        self._create_redirect_listener(conn, lb, port=80)

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTP_listener_after_HTTPS_redirection(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        self._create_redirect_listener(conn, lb, port=80)
        self._create_forward_listener(conn, lb, target_group_arn, port=8080)

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_several_HTTPS_redirections(self):
        conn, lb, _ = self._create_load_balancer()
        self._create_redirect_listener(conn, lb, port=80)
        self._create_redirect_listener(conn, lb, port=8080)

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "ELBv2 ALB my-lb has HTTP listener but it redirects to HTTPS."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_redirection_in_one_rule_only(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        listener_arn = self._create_forward_listener(
            conn, lb, target_group_arn, port=80
        )
        self._create_redirect_rule(conn, listener_arn, path="/login")

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_redirection_and_a_forward_rule(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        listener_arn = self._create_redirect_listener(conn, lb, port=80)
        self._create_forward_rule(conn, listener_arn, target_group_arn, path="/api/*")

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_redirection_in_every_rule(self):
        conn, lb, _ = self._create_load_balancer()
        listener_arn = self._create_redirect_listener(conn, lb, port=80)
        self._create_redirect_rule(conn, listener_arn, path="/login")

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "ELBv2 ALB my-lb has HTTP listener but it redirects to HTTPS."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @pytest.mark.parametrize("path", ["/*", "*"])
    @mock_aws
    def test_elbv2_with_HTTPS_redirection_of_every_path_before_the_default_rule(
        self, path
    ):
        conn, lb, _ = self._create_load_balancer()
        listener_arn = self._create_fixed_response_listener(conn, lb, port=80)
        self._create_redirect_rule(conn, listener_arn, path=path, priority=1)

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "ELBv2 ALB my-lb has HTTP listener but it redirects to HTTPS."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_forward_rule_before_HTTPS_redirection_of_every_path(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        listener_arn = self._create_fixed_response_listener(conn, lb, port=80)
        self._create_forward_rule(
            conn, listener_arn, target_group_arn, path="/api/*", priority=1
        )
        self._create_redirect_rule(conn, listener_arn, path="/*", priority=2)

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_forward_rule_after_HTTPS_redirection_of_every_path(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        listener_arn = self._create_fixed_response_listener(conn, lb, port=80)
        # The priority is a string in the API, and "10" sorts before "5"
        self._create_forward_rule(
            conn, listener_arn, target_group_arn, path="/api/*", priority=10
        )
        self._create_redirect_rule(conn, listener_arn, path="/*", priority=5)

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "ELBv2 ALB my-lb has HTTP listener but it redirects to HTTPS."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_redirection_of_every_path_in_path_pattern_config(self):
        conn, lb, _ = self._create_load_balancer()
        listener_arn = self._create_fixed_response_listener(conn, lb, port=80)
        self._create_redirect_rule(
            conn,
            listener_arn,
            priority=1,
            conditions=[
                {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}
            ],
        )

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "ELBv2 ALB my-lb has HTTP listener but it redirects to HTTPS."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @mock_aws
    def test_elbv2_with_HTTPS_redirection_of_every_path_of_one_host(self):
        conn, lb, _ = self._create_load_balancer()
        listener_arn = self._create_fixed_response_listener(conn, lb, port=80)
        self._create_redirect_rule(
            conn,
            listener_arn,
            priority=1,
            conditions=[
                {"Field": "path-pattern", "Values": ["/*"]},
                {"Field": "host-header", "Values": ["example.com"]},
            ],
        )

        result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    @pytest.mark.parametrize(
        "error",
        [
            client_error("AccessDenied"),
            client_error("ListenerNotFound"),
            ReadTimeoutError(endpoint_url="https://elasticloadbalancing"),
        ],
        ids=["AccessDenied", "ListenerNotFound", "ReadTimeoutError"],
    )
    @mock_aws
    def test_elbv2_with_unreadable_rules(self, error):
        conn, lb, _ = self._create_load_balancer()
        self._create_redirect_listener(conn, lb, port=80)
        self._create_redirect_listener(conn, lb, port=8080)

        with mock_describe_rules_error(error, port=8080):
            result = self._execute_check()

        assert len(result) == 0

    @mock_aws
    def test_elbv2_with_unreadable_rules_and_a_forward_listener(self):
        conn, lb, target_group_arn = self._create_load_balancer()
        self._create_redirect_listener(conn, lb, port=80)
        self._create_forward_listener(conn, lb, target_group_arn, port=8080)

        with mock_describe_rules_error(client_error("AccessDenied"), port=80):
            result = self._execute_check()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended == "ELBv2 ALB my-lb has non-encrypted listeners."
        )
        assert result[0].resource_id == "my-lb"
        assert result[0].resource_arn == lb["LoadBalancerArn"]

    def _create_load_balancer(self):
        conn = client("elbv2", region_name=AWS_REGION_EU_WEST_1)
        ec2 = resource("ec2", region_name=AWS_REGION_EU_WEST_1)

        security_group = ec2.create_security_group(
            GroupName="a-security-group", Description="First One"
        )
        vpc = ec2.create_vpc(CidrBlock="172.28.7.0/24", InstanceTenancy="default")
        subnet1 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.192/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZA,
        )
        subnet2 = ec2.create_subnet(
            VpcId=vpc.id,
            CidrBlock="172.28.7.0/26",
            AvailabilityZone=AWS_REGION_EU_WEST_1_AZB,
        )

        lb = conn.create_load_balancer(
            Name="my-lb",
            Subnets=[subnet1.id, subnet2.id],
            SecurityGroups=[security_group.id],
            Scheme="internal",
            Type="application",
        )["LoadBalancers"][0]

        target_group_arn = conn.create_target_group(
            Name="a-target",
            Protocol="HTTP",
            Port=8080,
            VpcId=vpc.id,
        )["TargetGroups"][0]["TargetGroupArn"]

        return conn, lb, target_group_arn

    def _create_forward_listener(self, conn, lb, target_group_arn, port):
        return conn.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=port,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": target_group_arn}],
        )["Listeners"][0]["ListenerArn"]

    def _create_redirect_listener(self, conn, lb, port):
        return conn.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=port,
            DefaultActions=[
                {
                    "Type": "redirect",
                    "RedirectConfig": {
                        "Protocol": "HTTPS",
                        "Port": "443",
                        "StatusCode": "HTTP_301",
                    },
                }
            ],
        )["Listeners"][0]["ListenerArn"]

    def _create_fixed_response_listener(self, conn, lb, port):
        return conn.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=port,
            DefaultActions=[
                {
                    "Type": "fixed-response",
                    "FixedResponseConfig": {
                        "ContentType": "text/plain",
                        "StatusCode": "404",
                    },
                }
            ],
        )["Listeners"][0]["ListenerArn"]

    def _create_forward_rule(
        self, conn, listener_arn, target_group_arn, path, priority=10
    ):
        conn.create_rule(
            ListenerArn=listener_arn,
            Priority=priority,
            Conditions=[{"Field": "path-pattern", "Values": [path]}],
            Actions=[{"Type": "forward", "TargetGroupArn": target_group_arn}],
        )

    def _create_redirect_rule(
        self, conn, listener_arn, path=None, priority=10, conditions=None
    ):
        conn.create_rule(
            ListenerArn=listener_arn,
            Priority=priority,
            Conditions=conditions or [{"Field": "path-pattern", "Values": [path]}],
            Actions=[
                {
                    "Type": "redirect",
                    "RedirectConfig": {
                        "Protocol": "HTTPS",
                        "Port": "443",
                        "StatusCode": "HTTP_301",
                    },
                }
            ],
        )

    def _execute_check(self):
        from prowler.providers.aws.services.elbv2.elbv2_service import ELBv2

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_aws_provider(
                    [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                ),
            ),
            mock.patch(
                "prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners.elbv2_client",
                new=ELBv2(
                    set_mocked_aws_provider(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
                        create_default_organization=False,
                    )
                ),
            ),
        ):
            from prowler.providers.aws.services.elbv2.elbv2_ssl_listeners.elbv2_ssl_listeners import (
                elbv2_ssl_listeners,
            )

            return elbv2_ssl_listeners().execute()
