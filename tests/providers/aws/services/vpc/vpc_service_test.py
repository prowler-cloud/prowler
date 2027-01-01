import json

import botocore
import mock
from boto3 import client, resource
from botocore.exceptions import ClientError
from moto import mock_aws

from prowler.providers.aws.services.vpc.vpc_service import VPC, Route
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

THIRD_PARTY_ACCOUNT = "178579023202"

make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call_endpoint_services(self, operation_name, kwarg):
    """Mock that returns VPC endpoint services from mixed owners:
    audited account, amazon, and a third-party account."""
    if operation_name == "DescribeVpcEndpointServices":
        return {
            "ServiceDetails": [
                {
                    "ServiceId": "vpce-svc-owned123",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-owned123",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": AWS_ACCOUNT_NUMBER,
                    "Tags": [{"Key": "Name", "Value": "owned-service"}],
                },
                {
                    "ServiceId": "vpce-svc-amazon456",
                    "ServiceName": "com.amazonaws.us-east-1.s3",
                    "ServiceType": [{"ServiceType": "Gateway"}],
                    "Owner": "amazon",
                    "Tags": [],
                },
                {
                    "ServiceId": "vpce-svc-thirdparty789",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-thirdparty789",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": THIRD_PARTY_ACCOUNT,
                    "Tags": [],
                },
            ],
            "ServiceNames": [],
        }
    if operation_name == "DescribeVpcEndpointServicePermissions":
        return {"AllowedPrincipals": []}
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_endpoint_services_policy_support(self, operation_name, kwarg):
    """Mock that returns VPC endpoint services from mixed owners with
    supported, unsupported, and missing VpcEndpointPolicySupported values."""
    if operation_name == "DescribeVpcEndpointServices":
        return {
            "ServiceDetails": [
                {
                    "ServiceId": "vpce-svc-owned123",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-owned123",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": AWS_ACCOUNT_NUMBER,
                    "VpcEndpointPolicySupported": True,
                    "Tags": [],
                },
                {
                    "ServiceId": "vpce-svc-amazon456",
                    "ServiceName": "com.amazonaws.us-east-1.email-smtp",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": "amazon",
                    "VpcEndpointPolicySupported": False,
                    "Tags": [],
                },
                {
                    "ServiceId": "vpce-svc-thirdparty789",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-thirdparty789",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": THIRD_PARTY_ACCOUNT,
                    "Tags": [],
                },
            ],
            "ServiceNames": [],
        }
    if operation_name == "DescribeVpcEndpointServicePermissions":
        return {"AllowedPrincipals": []}
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_endpoint_services_access_denied(self, operation_name, kwarg):
    """Mock where DescribeVpcEndpointServicePermissions raises AccessDenied."""
    if operation_name == "DescribeVpcEndpointServices":
        return {
            "ServiceDetails": [
                {
                    "ServiceId": "vpce-svc-owned123",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-owned123",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": AWS_ACCOUNT_NUMBER,
                    "Tags": [],
                },
            ],
            "ServiceNames": [],
        }
    if operation_name == "DescribeVpcEndpointServicePermissions":
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Access denied"}},
            operation_name,
        )
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_endpoint_services_unauthorized(self, operation_name, kwarg):
    """Mock where DescribeVpcEndpointServicePermissions raises UnauthorizedOperation."""
    if operation_name == "DescribeVpcEndpointServices":
        return {
            "ServiceDetails": [
                {
                    "ServiceId": "vpce-svc-owned123",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-owned123",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": AWS_ACCOUNT_NUMBER,
                    "Tags": [],
                },
            ],
            "ServiceNames": [],
        }
    if operation_name == "DescribeVpcEndpointServicePermissions":
        raise ClientError(
            {
                "Error": {
                    "Code": "UnauthorizedOperation",
                    "Message": "Unauthorized",
                }
            },
            operation_name,
        )
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_endpoint_services_not_found(self, operation_name, kwarg):
    """Mock where DescribeVpcEndpointServicePermissions raises InvalidVpcEndpointServiceId.NotFound."""
    if operation_name == "DescribeVpcEndpointServices":
        return {
            "ServiceDetails": [
                {
                    "ServiceId": "vpce-svc-owned123",
                    "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-owned123",
                    "ServiceType": [{"ServiceType": "Interface"}],
                    "Owner": AWS_ACCOUNT_NUMBER,
                    "Tags": [],
                },
            ],
            "ServiceNames": [],
        }
    if operation_name == "DescribeVpcEndpointServicePermissions":
        raise ClientError(
            {
                "Error": {
                    "Code": "InvalidVpcEndpointServiceId.NotFound",
                    "Message": "Service not found",
                }
            },
            operation_name,
        )
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call(self, operation_name, kwarg):
    if operation_name == "DescribeVpnConnections":
        return {
            "VpnConnections": [
                {
                    "VpnConnectionId": "vpn-1234567890abcdef0",
                    "CustomerGatewayId": "cgw-0123456789abcdef0",
                    "VpnGatewayId": "vgw-0123456789abcdef0",
                    "State": "available",
                    "Type": "ipsec.1",
                    "VgwTelemetry": [
                        {
                            "OutsideIpAddress": "192.168.1.1",
                            "Status": "UP",
                            "AcceptedRouteCount": 10,
                        },
                        {
                            "OutsideIpAddress": "192.168.1.2",
                            "Status": "UP",
                            "AcceptedRouteCount": 5,
                        },
                    ],
                    "Tags": [{"Key": "Name", "Value": "MyVPNConnection"}],
                }
            ]
        }
    return make_api_call(self, operation_name, kwarg)


class Test_VPC_Service:

    # Test VPC Service
    @mock_aws
    def test_service(self):
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert vpc.service == "ec2"

    # Test VPC Client
    @mock_aws
    def test_client(self):
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        for regional_client in vpc.regional_clients.values():
            assert regional_client.__class__.__name__ == "EC2"

    # Test VPC Session
    @mock_aws
    def test__get_session__(self):
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert vpc.session.__class__.__name__ == "Session"

    # Test VPC Session
    @mock_aws
    def test_audited_account(self):
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert vpc.audited_account == AWS_ACCOUNT_NUMBER

    # Test VPC Describe VPCs
    @mock_aws
    def test_describe_vpcs(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        # Create VPC
        vpc = ec2_client.create_vpc(
            CidrBlock="10.0.0.0/16",
            TagSpecifications=[
                {
                    "ResourceType": "vpc",
                    "Tags": [
                        {"Key": "test", "Value": "test"},
                    ],
                },
            ],
        )["Vpc"]
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert (
            len(vpc.vpcs) == 3
        )  # Number of AWS regions + created VPC, one default VPC per region
        for vpc in vpc.vpcs.values():
            if vpc.cidr_block == "10.0.0.0/16":
                assert vpc.tags == [
                    {"Key": "test", "Value": "test"},
                ]

    # Test VPC Describe Flow Logs
    @mock_aws
    def test_describe_flow_logs(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        new_vpc = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]
        # Create VPC Flow log
        ec2_client.create_flow_logs(
            ResourceType="VPC",
            ResourceIds=[new_vpc["VpcId"]],
            TrafficType="ALL",
            LogDestinationType="cloud-watch-logs",
            LogGroupName="test_logs",
            DeliverLogsPermissionArn="arn:aws:iam::"
            + str(AWS_ACCOUNT_NUMBER)
            + ":role/test-role",
        )
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        # Search created VPC among default ones
        for vpc_iter in vpc.vpcs.values():
            if vpc_iter.id == new_vpc["VpcId"]:
                assert vpc_iter.flow_log is True

    # Test VPC Describe VPC Peering connections
    @mock_aws
    def test_describe_vpc_peering_connections(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        # Create VPCs peers
        vpc = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")
        peer_vpc = ec2_client.create_vpc(CidrBlock="11.0.0.0/16")
        vpc_pcx = ec2_client.create_vpc_peering_connection(
            VpcId=vpc["Vpc"]["VpcId"],
            PeerVpcId=peer_vpc["Vpc"]["VpcId"],
            TagSpecifications=[
                {
                    "ResourceType": "vpc-peering-connection",
                    "Tags": [
                        {"Key": "test", "Value": "test"},
                    ],
                },
            ],
        )
        vpc_pcx_id = vpc_pcx["VpcPeeringConnection"]["VpcPeeringConnectionId"]

        vpc_pcx = ec2_client.accept_vpc_peering_connection(
            VpcPeeringConnectionId=vpc_pcx_id
        )
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert len(vpc.vpc_peering_connections) == 1
        assert vpc.vpc_peering_connections[0].id == vpc_pcx_id
        assert vpc.vpc_peering_connections[0].requester_cidr == "10.0.0.0/16"
        assert vpc.vpc_peering_connections[0].accepter_cidr == "11.0.0.0/16"
        assert vpc.vpc_peering_connections[0].tags == [
            {"Key": "test", "Value": "test"},
        ]

    # Test VPC Describe VPC Peering connections
    @mock_aws
    def test__describe_route_tables__(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        _ = resource("ec2", region_name=AWS_REGION_US_EAST_1)

        # Create VPCs peers as well as a route
        vpc = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")
        peer_vpc = ec2_client.create_vpc(CidrBlock="11.0.0.0/16")
        vpc_pcx = ec2_client.create_vpc_peering_connection(
            VpcId=vpc["Vpc"]["VpcId"], PeerVpcId=peer_vpc["Vpc"]["VpcId"]
        )
        vpc_pcx_id = vpc_pcx["VpcPeeringConnection"]["VpcPeeringConnectionId"]

        vpc_pcx = ec2_client.accept_vpc_peering_connection(
            VpcPeeringConnectionId=vpc_pcx_id
        )
        main_route_table_id = ec2_client.describe_route_tables(
            Filters=[
                {"Name": "vpc-id", "Values": [vpc["Vpc"]["VpcId"]]},
                {"Name": "association.main", "Values": ["true"]},
            ]
        )["RouteTables"][0]["RouteTableId"]
        # FilterNotImplementedError: The filter 'route.vpc-peering-connection-id' for DescribeRouteTables has not been implemented in Moto yet.
        # main_route_table = ec2_resource.RouteTable(main_route_table_id)
        # main_route_table.create_route(
        #     DestinationCidrBlock="10.0.0.4/24", VpcPeeringConnectionId=vpc_pcx_id
        # )

        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        vpc.vpc_peering_connections[0].route_tables = [
            Route(
                id=main_route_table_id,
                destination_cidrs=["10.0.0.4/24"],
            )
        ]
        assert len(vpc.vpc_peering_connections[0].route_tables) == 1
        assert vpc.vpc_peering_connections[0].id == vpc_pcx_id

    # Test that IPv6 CIDRs and routes of VPC Peering connections are read
    @mock_aws
    def test_vpc_peering_connection_ipv6(self):
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        vpc_id = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        peer_vpc_id = ec2_client.create_vpc(CidrBlock="11.0.0.0/16")["Vpc"]["VpcId"]
        pcx_id = ec2_client.create_vpc_peering_connection(
            VpcId=vpc_id, PeerVpcId=peer_vpc_id
        )["VpcPeeringConnection"]["VpcPeeringConnectionId"]

        def mock_make_api_call(self, operation_name, kwarg):
            response = make_api_call(self, operation_name, kwarg)
            if operation_name == "DescribeVpcPeeringConnections":
                connection = response["VpcPeeringConnections"][0]
                connection["RequesterVpcInfo"]["Ipv6CidrBlockSet"] = [
                    {"Ipv6CidrBlock": "2600:1f18:aaaa:aa00::/56"}
                ]
                connection["AccepterVpcInfo"]["Ipv6CidrBlockSet"] = [
                    {"Ipv6CidrBlock": "2600:1f18:bbbb:bb00::/56"}
                ]
            if operation_name == "DescribeRouteTables":
                response["RouteTables"] = [
                    {
                        "RouteTableId": "rtb-1",
                        "Routes": [
                            {
                                "DestinationCidrBlock": "11.0.1.0/24",
                                "Origin": "CreateRoute",
                                "VpcPeeringConnectionId": pcx_id,
                            },
                            {
                                "DestinationIpv6CidrBlock": "::/0",
                                "Origin": "CreateRoute",
                                "VpcPeeringConnectionId": pcx_id,
                            },
                            # Routes of another peering connection in the same table
                            {
                                "DestinationCidrBlock": "0.0.0.0/0",
                                "Origin": "CreateRoute",
                                "VpcPeeringConnectionId": "pcx-other",
                            },
                            {
                                "DestinationIpv6CidrBlock": "2600:1f18:dddd::/56",
                                "Origin": "CreateRoute",
                                "VpcPeeringConnectionId": "pcx-other",
                            },
                            {
                                "DestinationIpv6CidrBlock": "2600:1f18:cccc::/64",
                                "Origin": "CreateRoute",
                                "GatewayId": "igw-1",
                            },
                        ],
                    }
                ]
            return response

        with mock.patch(
            "botocore.client.BaseClient._make_api_call", new=mock_make_api_call
        ):
            vpc = VPC(set_mocked_aws_provider([AWS_REGION_US_EAST_1]))

        peering = vpc.vpc_peering_connections[0]
        assert peering.requester_ipv6_cidrs == ["2600:1f18:aaaa:aa00::/56"]
        assert peering.accepter_ipv6_cidrs == ["2600:1f18:bbbb:bb00::/56"]
        assert peering.route_tables[0].destination_cidrs == ["11.0.1.0/24", "::/0"]

    # Test VPC Describe VPC Endpoints
    @mock_aws
    def test_describe_vpc_endpoints(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        # Create VPC endpoint
        vpc = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]

        route_table = ec2_client.create_route_table(VpcId=vpc["VpcId"])["RouteTable"]
        endpoint = ec2_client.create_vpc_endpoint(
            VpcId=vpc["VpcId"],
            ServiceName="com.amazonaws.us-east-1.s3",
            RouteTableIds=[route_table["RouteTableId"]],
            VpcEndpointType="Gateway",
            PolicyDocument=json.dumps(
                {
                    "Statement": [
                        {
                            "Action": "*",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Resource": "*",
                        }
                    ]
                }
            ),
            TagSpecifications=[
                {
                    "ResourceType": "vpc-endpoint",
                    "Tags": [
                        {"Key": "test", "Value": "test"},
                    ],
                },
            ],
        )["VpcEndpoint"]["VpcEndpointId"]
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert len(vpc.vpc_endpoints) == 1
        assert vpc.vpc_endpoints[0].id == endpoint
        assert vpc.vpc_endpoints[0].tags == [
            {"Key": "test", "Value": "test"},
        ]
        assert vpc.vpc_endpoints[0].type == "Gateway"

    # Test VPC Describe VPC Endpoint Services
    @mock_aws
    def test_describe_vpc_endpoint_services(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        elbv2_client = client("elbv2", region_name=AWS_REGION_US_EAST_1)

        vpc = ec2_client.create_vpc(
            CidrBlock="172.28.7.0/24", InstanceTenancy="default"
        )
        subnet = ec2_client.create_subnet(
            VpcId=vpc["Vpc"]["VpcId"],
            CidrBlock="172.28.7.192/26",
            AvailabilityZone=f"{AWS_REGION_US_EAST_1}a",
        )
        lb_name = "lb_vpce-test"
        lb_arn = elbv2_client.create_load_balancer(
            Name=lb_name,
            Subnets=[subnet["Subnet"]["SubnetId"]],
            Scheme="internal",
            Type="network",
        )["LoadBalancers"][0]["LoadBalancerArn"]

        endpoint = ec2_client.create_vpc_endpoint_service_configuration(
            NetworkLoadBalancerArns=[lb_arn],
            TagSpecifications=[
                {
                    "ResourceType": "vpc-endpoint-service-configuration",
                    "Tags": [
                        {"Key": "test", "Value": "test"},
                    ],
                },
            ],
        )
        endpoint_id = endpoint["ServiceConfiguration"]["ServiceId"]
        endpoint_arn = f"arn:aws:ec2:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:vpc-endpoint-service/{endpoint_id}"
        endpoint_service = endpoint["ServiceConfiguration"]["ServiceName"]

        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)

        for vpce in vpc.vpc_endpoint_services:
            assert vpce.arn == endpoint_arn
            assert vpce.id == endpoint_id
            assert vpce.service == endpoint_service
            assert vpce.owner_id == AWS_ACCOUNT_NUMBER
            assert vpce.allowed_principals == []
            assert vpce.region == AWS_REGION_US_EAST_1
            assert vpce.tags == []

    # Test VPC Describe VPC Subnets
    @mock_aws
    def test_describe_vpc_subnets(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        # Create VPC
        vpc_id = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        default_sg = ec2_client.describe_security_groups(GroupNames=["default"])[
            "SecurityGroups"
        ][0]
        default_sg_id = default_sg["GroupId"]
        ec2_client.authorize_security_group_ingress(
            GroupId=default_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 389,
                    "ToPort": 389,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        subnet_id = ec2_client.create_subnet(
            VpcId=vpc_id,
            CidrBlock="10.0.0.0/16",
            AvailabilityZone=f"{AWS_REGION_US_EAST_1}a",
        )["Subnet"]["SubnetId"]
        # add default route of subnet to an internet gateway to make it public
        igw_id = ec2_client.create_internet_gateway()["InternetGateway"][
            "InternetGatewayId"
        ]
        # attach internet gateway to subnet
        ec2_client.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
        # create route table
        route_table_id = ec2_client.create_route_table(VpcId=vpc_id)["RouteTable"][
            "RouteTableId"
        ]
        # associate route table with subnet
        ec2_client.associate_route_table(
            RouteTableId=route_table_id, SubnetId=subnet_id
        )
        # add route to route table
        ec2_client.create_route(
            RouteTableId=route_table_id,
            DestinationCidrBlock="0.0.0.0/0",
            GatewayId=igw_id,
        )
        # VPC client for this test class
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert (
            len(vpc.vpcs) == 3
        )  # Number of AWS regions + created VPC, one default VPC per region
        for vpc in vpc.vpcs.values():
            if vpc.cidr_block == "10.0.0.0/16":
                assert vpc.subnets[0].id == subnet_id
                assert vpc.subnets[0].default is False
                assert vpc.subnets[0].vpc_id == vpc_id
                assert vpc.subnets[0].cidr_block == "10.0.0.0/16"
                assert vpc.subnets[0].availability_zone == f"{AWS_REGION_US_EAST_1}a"
                assert vpc.subnets[0].public
                assert vpc.subnets[0].public_ipv6 is False
                assert vpc.subnets[0].nat_gateway is False
                assert vpc.subnets[0].region == AWS_REGION_US_EAST_1
                assert vpc.subnets[0].tags == []

    @mock_aws
    def test_describe_vpc_subnets_public_ipv6_route(self):
        # ::/0 → IGW must set public_ipv6=True even when there is no
        # IPv4 default route on the same table.
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        vpc_id = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnet_id = ec2_client.create_subnet(
            VpcId=vpc_id,
            CidrBlock="10.0.0.0/16",
            AvailabilityZone=f"{AWS_REGION_US_EAST_1}a",
        )["Subnet"]["SubnetId"]
        igw_id = ec2_client.create_internet_gateway()["InternetGateway"][
            "InternetGatewayId"
        ]
        ec2_client.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
        route_table_id = ec2_client.create_route_table(VpcId=vpc_id)["RouteTable"][
            "RouteTableId"
        ]
        ec2_client.associate_route_table(
            RouteTableId=route_table_id, SubnetId=subnet_id
        )
        ec2_client.create_route(
            RouteTableId=route_table_id,
            DestinationIpv6CidrBlock="::/0",
            GatewayId=igw_id,
        )

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        target_subnet = None
        for v in vpc.vpcs.values():
            if v.cidr_block == "10.0.0.0/16":
                target_subnet = v.subnets[0]
                break
        assert target_subnet is not None
        assert target_subnet.id == subnet_id
        assert target_subnet.public is False
        assert target_subnet.public_ipv6 is True

    # Test VPC Describe VPC Subnets using the main route table of their own VPC
    @mock_aws
    def test_describe_vpc_subnets_main_route_table_of_other_vpc(self):
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)

        def create_vpc_with_subnet(cidr_block):
            vpc_id = ec2_client.create_vpc(CidrBlock=cidr_block)["Vpc"]["VpcId"]
            subnet_id = ec2_client.create_subnet(
                VpcId=vpc_id,
                CidrBlock=cidr_block,
                AvailabilityZone=f"{AWS_REGION_US_EAST_1}a",
            )["Subnet"]["SubnetId"]
            return vpc_id, subnet_id

        public_vpc_id, public_subnet_id = create_vpc_with_subnet("10.0.0.0/16")
        _, private_subnet_id = create_vpc_with_subnet("10.1.0.0/16")

        # Only the main route table of the first VPC routes to the Internet
        main_route_table_id = ec2_client.describe_route_tables(
            Filters=[
                {"Name": "vpc-id", "Values": [public_vpc_id]},
                {"Name": "association.main", "Values": ["true"]},
            ]
        )["RouteTables"][0]["RouteTableId"]
        igw_id = ec2_client.create_internet_gateway()["InternetGateway"][
            "InternetGatewayId"
        ]
        ec2_client.attach_internet_gateway(
            InternetGatewayId=igw_id, VpcId=public_vpc_id
        )
        ec2_client.create_route(
            RouteTableId=main_route_table_id,
            DestinationCidrBlock="0.0.0.0/0",
            GatewayId=igw_id,
        )

        vpc = VPC(
            set_mocked_aws_provider([AWS_REGION_US_EAST_1]),
        )

        assert vpc.vpc_subnets[public_subnet_id].public is True
        assert vpc.vpc_subnets[private_subnet_id].public is False

    @mock_aws
    def test_vpc_subnet_with_open_nacl(self):
        # Generate VPC Client
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        # Create VPC
        vpc_id = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnet_id = ec2_client.create_subnet(
            VpcId=vpc_id,
            CidrBlock="10.0.0.0/16",
            AvailabilityZone=f"{AWS_REGION_US_EAST_1}a",
        )["Subnet"]["SubnetId"]
        nacl_id = ec2_client.create_network_acl(VpcId=vpc_id)["NetworkAcl"][
            "NetworkAclId"
        ]
        ec2_client.create_network_acl_entry(
            NetworkAclId=nacl_id,
            RuleNumber=100,
            Protocol="-1",
            RuleAction="allow",
            Egress=False,
            CidrBlock="0.0.0.0/0",
        )
        ec2_client.create_network_acl_entry(
            NetworkAclId=nacl_id,
            RuleNumber=200,
            Protocol="-1",
            RuleAction="allow",
            Egress=True,
            CidrBlock="0.0.0.0/0",
        )
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        from prowler.providers.aws.services.vpc.vpc_service import VPC

        vpc = VPC(aws_provider)
        assert (
            len(vpc.vpcs) == 3
        )  # Number of AWS regions + created VPC, one default VPC per region
        for vpc in vpc.vpcs.values():
            if vpc.cidr_block == "10.0.0.0/16":
                assert vpc.subnets[0].id == subnet_id
                assert vpc.subnets[0].vpc_id == vpc_id
                assert vpc.subnets[0].availability_zone == f"{AWS_REGION_US_EAST_1}a"
                assert vpc.subnets[0].region == AWS_REGION_US_EAST_1

    # Test VPC Describe VPN Connections
    @mock.patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
    def test_describe_vpn_connections(self):
        # Generate VPC Client

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        vpc = VPC(aws_provider)

        vpn_arn = f"arn:{aws_provider.identity.partition}:ec2:{AWS_REGION_US_EAST_1}:{aws_provider.identity.account}:vpn-connection/vpn-1234567890abcdef0"
        assert len(vpc.vpn_connections) == 1
        assert vpn_arn in vpc.vpn_connections
        vpn_conn = vpc.vpn_connections[vpn_arn]
        assert vpn_conn.id == "vpn-1234567890abcdef0"
        assert vpn_conn.region == AWS_REGION_US_EAST_1
        assert vpn_conn.arn == vpn_arn
        assert len(vpn_conn.tunnels) == 2

    # Test VPC Endpoint Services filters out third-party and Amazon-owned services
    @mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_endpoint_services,
    )
    def test_describe_vpc_endpoint_services_filters_third_party(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        vpc = VPC(aws_provider)

        # Only the service owned by the audited account should be collected
        assert len(vpc.vpc_endpoint_services) == 1
        assert vpc.vpc_endpoint_services[0].id == "vpce-svc-owned123"
        assert vpc.vpc_endpoint_services[0].owner_id == AWS_ACCOUNT_NUMBER
        assert vpc.vpc_endpoint_services[0].service == (
            "com.amazonaws.vpce.us-east-1.vpce-svc-owned123"
        )
        assert vpc.vpc_endpoint_services[0].region == AWS_REGION_US_EAST_1
        # Third-party service (178579023202) must NOT be in the list
        for svc in vpc.vpc_endpoint_services:
            assert svc.owner_id != THIRD_PARTY_ACCOUNT
            assert svc.owner_id != "amazon"

    # Test that AccessDenied in DescribeVpcEndpointServicePermissions is handled gracefully
    @mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_endpoint_services_access_denied,
    )
    def test_describe_vpc_endpoint_service_permissions_access_denied(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        vpc = VPC(aws_provider)

        assert len(vpc.vpc_endpoint_services) == 1
        assert vpc.vpc_endpoint_services[0].id == "vpce-svc-owned123"
        # allowed_principals must remain empty when AccessDenied is raised
        assert vpc.vpc_endpoint_services[0].allowed_principals == []

    # Test that UnauthorizedOperation in DescribeVpcEndpointServicePermissions is handled gracefully
    @mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_endpoint_services_unauthorized,
    )
    def test_describe_vpc_endpoint_service_permissions_unauthorized(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        vpc = VPC(aws_provider)

        assert len(vpc.vpc_endpoint_services) == 1
        assert vpc.vpc_endpoint_services[0].id == "vpce-svc-owned123"
        # allowed_principals must remain empty when UnauthorizedOperation is raised
        assert vpc.vpc_endpoint_services[0].allowed_principals == []

    # Test that InvalidVpcEndpointServiceId.NotFound in DescribeVpcEndpointServicePermissions is handled gracefully
    @mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_endpoint_services_not_found,
    )
    def test_describe_vpc_endpoint_service_permissions_not_found(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        vpc = VPC(aws_provider)

        assert len(vpc.vpc_endpoint_services) == 1
        assert vpc.vpc_endpoint_services[0].id == "vpce-svc-owned123"
        # allowed_principals must remain empty when service is not found
        assert vpc.vpc_endpoint_services[0].allowed_principals == []

    # Test VPC Endpoint Services records policy support for every service owner
    @mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_endpoint_services_policy_support,
    )
    def test_describe_vpc_endpoint_services_records_policy_support(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        vpc = VPC(aws_provider)

        # Policy support is recorded for every service, regardless of owner
        assert (
            vpc.vpc_endpoint_policy_supported[
                "com.amazonaws.vpce.us-east-1.vpce-svc-owned123"
            ]
            is True
        )
        assert (
            vpc.vpc_endpoint_policy_supported["com.amazonaws.us-east-1.email-smtp"]
            is False
        )
        # A missing VpcEndpointPolicySupported field is stored as None (unknown),
        # never as False, so the check still evaluates the endpoint
        assert (
            "com.amazonaws.vpce.us-east-1.vpce-svc-thirdparty789"
            in vpc.vpc_endpoint_policy_supported
        )
        assert (
            vpc.vpc_endpoint_policy_supported[
                "com.amazonaws.vpce.us-east-1.vpce-svc-thirdparty789"
            ]
            is None
        )
        # Only the service owned by the audited account is collected for auditing
        assert len(vpc.vpc_endpoint_services) == 1
        assert vpc.vpc_endpoint_services[0].id == "vpce-svc-owned123"
