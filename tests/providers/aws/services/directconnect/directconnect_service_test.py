import botocore
from mock import patch
from moto import mock_aws

from prowler.providers.aws.services.directconnect.directconnect_service import (
    DirectConnect,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

# Mocking DX Calls - Moto does not allow describe connection across all DXs
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwargs):
    """
    As you can see the operation_name has the list_analyzers snake_case form but
    we are using the ListAnalyzers form.
    Rationale -> https://github.com/boto/botocore/blob/develop/botocore/client.py#L810:L816

    We have to mock every AWS API call using Boto3
    """
    if operation_name == "DescribeConnections":
        return {
            "connections": [
                {
                    "ownerAccount": AWS_ACCOUNT_NUMBER,
                    "connectionId": "dx-moto-test-conn-20241022005109",
                    "connectionName": "test-conn",
                    "connectionState": "available",
                    "region": AWS_REGION_US_EAST_1,
                    "location": "Ashburn",
                    "bandwidth": "5000",
                    "vlan": 123,
                    "tags": [
                        {"key": "string", "value": "string"},
                    ],
                },
            ]
        }

    if operation_name == "DescribeVirtualInterfaces":
        return {
            "virtualInterfaces": [
                {
                    "ownerAccount": AWS_ACCOUNT_NUMBER,
                    "virtualInterfaceId": "vif-moto-test-conn",
                    "location": "Ashburn",
                    "connectionId": "dx-moto-test-conn-20241022005109",
                    "virtualInterfaceType": "public",
                    "virtualInterfaceName": "test-viff",
                    "vlan": 123,
                    "asn": 123,
                    "amazonSideAsn": 123,
                    "addressFamily": "ipv4",
                    "virtualInterfaceState": "available",
                    "customerRouterConfig": "test",
                    "mtu": 123,
                    "jumboFrameCapable": True,
                    "virtualGatewayId": "vgw-moto-test-conn",
                    "directConnectGatewayId": "dxgw-moto-test-conn",
                    "region": AWS_REGION_US_EAST_1,
                    "tags": [
                        {"key": "string", "value": "string"},
                    ],
                    "siteLinkEnabled": True,
                },
                {
                    "ownerAccount": AWS_ACCOUNT_NUMBER,
                    "virtualInterfaceId": "vif-moto-test-conn-2",
                    "location": "Ashburn",
                    "connectionId": "dx-moto-test-conn-202410220051092",
                    "virtualInterfaceType": "public",
                    "virtualInterfaceName": "test-viff-2",
                    "vlan": 123,
                    "asn": 123,
                    "amazonSideAsn": 123,
                    "addressFamily": "ipv4",
                    "virtualInterfaceState": "available",
                    "customerRouterConfig": "test",
                    "mtu": 123,
                    "jumboFrameCapable": True,
                    "virtualGatewayId": "vgw-moto-test-conn",
                    "directConnectGatewayId": "dxgw-moto-test-conn",
                    "region": AWS_REGION_US_EAST_1,
                    "tags": [
                        {"key": "string", "value": "string"},
                    ],
                    "siteLinkEnabled": True,
                },
            ]
        }
    return make_api_call(self, operation_name, kwargs)


def mock_generate_regional_clients(provider, service):
    regional_client = provider._session.current_session.client(
        service, region_name=AWS_REGION_US_EAST_1
    )
    regional_client.region = AWS_REGION_US_EAST_1
    return {AWS_REGION_US_EAST_1: regional_client}


@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
# Patch every AWS call using Boto3
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
class Test_DirectConnect_Service:
    # Test DirectConnect Service
    @mock_aws
    def test_service(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert directconnect.service == "directconnect"

    # Test DirectConnect client
    @mock_aws
    def test_client(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        for regional_client in directconnect.regional_clients.values():
            assert regional_client.__class__.__name__ == "DirectConnect"

    # Test DirectConnect session
    @mock_aws
    def test__get_session__(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert directconnect.session.__class__.__name__ == "Session"

    # Test DirectConnect Session
    @mock_aws
    def test_audited_account(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert directconnect.audited_account == AWS_ACCOUNT_NUMBER

    @mock_aws
    def test_describe_connect(self):
        arn = f"arn:aws:directconnect:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:dxcon/dx-moto-test-conn-20241022005109"

        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert len(directconnect.connections) == 1
        assert directconnect.connections[arn].region == AWS_REGION_US_EAST_1
        assert directconnect.connections[arn].location == "Ashburn"
        assert directconnect.connections[arn].name == "test-conn"
        assert directconnect.connections[arn].id == "dx-moto-test-conn-20241022005109"

    @mock_aws
    def test_describe_vif(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        vif_arn = f"arn:aws:directconnect:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:dxvif/vif-moto-test-conn"
        assert len(directconnect.vifs) == 2
        assert directconnect.vifs[vif_arn].arn == vif_arn
        assert directconnect.vifs[vif_arn].region == AWS_REGION_US_EAST_1
        assert directconnect.vifs[vif_arn].location == "Ashburn"
        assert (
            directconnect.vifs[vif_arn].connection_id
            == "dx-moto-test-conn-20241022005109"
        )
        assert directconnect.vifs[vif_arn].vgw_gateway_id == "vgw-moto-test-conn"
        assert directconnect.vifs[vif_arn].dx_gateway_id == "dxgw-moto-test-conn"
        assert directconnect.vifs[vif_arn].name == "test-viff"

    @mock_aws
    def test_describe_vgws(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        vgw_arn = f"arn:aws:directconnect:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:virtual-gateway/vgw-moto-test-conn"
        dxgw_arn = f"arn:aws:directconnect:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:dx-gateway/dxgw-moto-test-conn"
        assert len(directconnect.vifs) == 2
        assert len(directconnect.vgws) == 1
        assert len(directconnect.dxgws) == 1
        assert directconnect.vgws[vgw_arn].region == AWS_REGION_US_EAST_1
        assert directconnect.vgws[vgw_arn].id == "vgw-moto-test-conn"
        assert directconnect.vgws[vgw_arn].connections == [
            "dx-moto-test-conn-20241022005109",
            "dx-moto-test-conn-202410220051092",
        ]
        assert directconnect.vgws[vgw_arn].vifs == [
            "vif-moto-test-conn",
            "vif-moto-test-conn-2",
        ]
        assert directconnect.dxgws[dxgw_arn].region == AWS_REGION_US_EAST_1
        assert directconnect.dxgws[dxgw_arn].id == "dxgw-moto-test-conn"
        assert directconnect.dxgws[dxgw_arn].connections == [
            "dx-moto-test-conn-20241022005109",
            "dx-moto-test-conn-202410220051092",
        ]
        assert directconnect.dxgws[dxgw_arn].vifs == [
            "vif-moto-test-conn",
            "vif-moto-test-conn-2",
        ]


# Two-page responses: page one carries a nextToken, page two holds the
# redundant connection and VIF. Records every call so the tests can assert
# the token from page one is passed on the second call.
paginated_calls = []


def _connection(connection_id, location):
    return {
        "connectionId": connection_id,
        "connectionName": connection_id,
        "location": location,
    }


def _vif(vif_id, connection_id, location):
    return {
        "virtualInterfaceId": vif_id,
        "virtualInterfaceName": vif_id,
        "connectionId": connection_id,
        "virtualGatewayId": "vgw-1",
        "directConnectGatewayId": "dxgw-1",
        "location": location,
    }


def mock_make_api_call_paginated(self, operation_name, kwargs):
    paginated_calls.append((operation_name, dict(kwargs)))
    second_page = kwargs.get("nextToken") == "page-2-token"
    if operation_name == "DescribeConnections":
        if second_page:
            return {"connections": [_connection("dxcon-2", "Chicago")]}
        return {
            "connections": [_connection("dxcon-1", "Ashburn")],
            "nextToken": "page-2-token",
        }
    if operation_name == "DescribeVirtualInterfaces":
        if second_page:
            return {"virtualInterfaces": [_vif("dxvif-2", "dxcon-2", "Chicago")]}
        return {
            "virtualInterfaces": [_vif("dxvif-1", "dxcon-1", "Ashburn")],
            "nextToken": "page-2-token",
        }
    return make_api_call(self, operation_name, kwargs)


def mock_make_api_call_repeated_token(self, operation_name, kwargs):
    paginated_calls.append((operation_name, dict(kwargs)))
    if operation_name == "DescribeConnections":
        # Same token on every page: the loop must stop, not spin.
        return {
            "connections": [_connection("dxcon-1", "Ashburn")],
            "nextToken": "stuck-token",
        }
    if operation_name == "DescribeVirtualInterfaces":
        return {
            "virtualInterfaces": [_vif("dxvif-1", "dxcon-1", "Ashburn")],
            "nextToken": "stuck-token",
        }
    return make_api_call(self, operation_name, kwargs)


def _mock_vifs(vifs):
    """Return the VIFs as DescribeVirtualInterfaces does: only with the gateway they use."""

    def _mock(self, operation_name, kwargs):
        if operation_name == "DescribeConnections":
            return {"connections": []}
        if operation_name == "DescribeVirtualInterfaces":
            return {
                "virtualInterfaces": [
                    {
                        "virtualInterfaceName": vif["virtualInterfaceId"],
                        "location": "Ashburn",
                        **vif,
                    }
                    for vif in vifs
                ]
            }
        return make_api_call(self, operation_name, kwargs)

    return _mock


@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call_paginated)
class Test_DirectConnect_Service_Pagination:
    @mock_aws
    def test_describe_calls_follow_pagination(self):
        paginated_calls.clear()
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert {conn.id for conn in directconnect.connections.values()} == {
            "dxcon-1",
            "dxcon-2",
        }
        assert {conn.location for conn in directconnect.connections.values()} == {
            "Ashburn",
            "Chicago",
        }
        assert {vif.id for vif in directconnect.vifs.values()} == {
            "dxvif-1",
            "dxvif-2",
        }
        # Gateway aggregation spans both pages.
        vgw = next(iter(directconnect.vgws.values()))
        assert vgw.vifs == ["dxvif-1", "dxvif-2"]
        for operation in ("DescribeConnections", "DescribeVirtualInterfaces"):
            tokens = [
                call[1].get("nextToken")
                for call in paginated_calls
                if call[0] == operation
            ]
            assert tokens == [None, "page-2-token"]


@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
@patch(
    "botocore.client.BaseClient._make_api_call",
    new=mock_make_api_call_repeated_token,
)
class Test_DirectConnect_Repeated_Token:
    @mock_aws
    def test_repeated_token_stops_the_loop(self):
        paginated_calls.clear()
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert len(directconnect.connections) == 1
        assert len(directconnect.vifs) == 1
        # The replayed page must not double-count the VIF on its
        # gateways: one VIF on one connection is not redundant.
        vgw = next(iter(directconnect.vgws.values()))
        assert vgw.vifs == ["dxvif-1"]
        assert vgw.connections == ["dxcon-1"]
        dxgw = next(iter(directconnect.dxgws.values()))
        assert dxgw.vifs == ["dxvif-1"]
        assert dxgw.connections == ["dxcon-1"]
        for operation in ("DescribeConnections", "DescribeVirtualInterfaces"):
            tokens = [
                call[1].get("nextToken")
                for call in paginated_calls
                if call[0] == operation
            ]
            assert tokens == [None, "stuck-token"]


def mock_make_api_call_public_vif(self, operation_name, kwargs):
    # Page one is a public VIF: AWS omits virtualGatewayId and
    # directConnectGatewayId for it. Page two is a private VIF.
    if operation_name == "DescribeConnections":
        return {"connections": []}
    if operation_name == "DescribeVirtualInterfaces":
        if kwargs.get("nextToken") == "page-2-token":
            return {"virtualInterfaces": [_vif("dxvif-2", "dxcon-2", "Chicago")]}
        return {
            "virtualInterfaces": [
                {
                    "virtualInterfaceId": "dxvif-public",
                    "virtualInterfaceName": "dxvif-public",
                    "connectionId": "dxcon-1",
                    "location": "Ashburn",
                }
            ],
            "nextToken": "page-2-token",
        }
    return make_api_call(self, operation_name, kwargs)


@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call_public_vif)
class Test_DirectConnect_Public_VIF:
    @mock_aws
    def test_vif_without_gateway_ids_does_not_stop_collection(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        assert {vif.id for vif in directconnect.vifs.values()} == {
            "dxvif-public",
            "dxvif-2",
        }
        public_vif = next(
            vif for vif in directconnect.vifs.values() if vif.id == "dxvif-public"
        )
        assert public_vif.vgw_gateway_id is None
        assert public_vif.dx_gateway_id is None
        vgw = next(iter(directconnect.vgws.values()))
        assert vgw.vifs == ["dxvif-2"]


def mock_make_api_call_shared_connection(self, operation_name, kwargs):
    # Two distinct VIFs on the same gateways share one physical
    # connection, split across pages.
    if operation_name == "DescribeConnections":
        return {"connections": [_connection("dxcon-1", "Ashburn")]}
    if operation_name == "DescribeVirtualInterfaces":
        if kwargs.get("nextToken") == "page-2-token":
            return {"virtualInterfaces": [_vif("dxvif-2", "dxcon-1", "Ashburn")]}
        return {
            "virtualInterfaces": [_vif("dxvif-1", "dxcon-1", "Ashburn")],
            "nextToken": "page-2-token",
        }
    return make_api_call(self, operation_name, kwargs)


@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
@patch(
    "botocore.client.BaseClient._make_api_call",
    new=mock_make_api_call_shared_connection,
)
class Test_DirectConnect_Shared_Connection:
    @mock_aws
    def test_shared_connection_counted_once_per_gateway(self):
        aws_provider = set_mocked_aws_provider(AWS_REGION_US_EAST_1)
        directconnect = DirectConnect(aws_provider)
        # Both VIFs are kept, but they depend on one physical
        # connection, so neither gateway is redundant.
        vgw = next(iter(directconnect.vgws.values()))
        assert vgw.vifs == ["dxvif-1", "dxvif-2"]
        assert vgw.connections == ["dxcon-1"]
        dxgw = next(iter(directconnect.dxgws.values()))
        assert dxgw.vifs == ["dxvif-1", "dxvif-2"]
        assert dxgw.connections == ["dxcon-1"]


@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
class Test_DirectConnect_Service_VIF_Gateways:
    @mock_aws
    def test_vifs_with_one_gateway_or_none(self):
        vifs = [
            {
                "virtualInterfaceId": "dxvif-vgw",
                "connectionId": "dxcon-1",
                "virtualGatewayId": "vgw-1",
            },
            {
                "virtualInterfaceId": "dxvif-dxgw",
                "connectionId": "dxcon-1",
                "directConnectGatewayId": "dxgw-1",
            },
            {"virtualInterfaceId": "dxvif-public", "connectionId": "dxcon-1"},
        ]
        with patch("botocore.client.BaseClient._make_api_call", new=_mock_vifs(vifs)):
            directconnect = DirectConnect(set_mocked_aws_provider(AWS_REGION_US_EAST_1))
        assert {
            vif.id: (vif.vgw_gateway_id, vif.dx_gateway_id)
            for vif in directconnect.vifs.values()
        } == {
            "dxvif-vgw": ("vgw-1", None),
            "dxvif-dxgw": (None, "dxgw-1"),
            "dxvif-public": (None, None),
        }
        assert [vgw.vifs for vgw in directconnect.vgws.values()] == [["dxvif-vgw"]]
        assert [dxgw.vifs for dxgw in directconnect.dxgws.values()] == [["dxvif-dxgw"]]

    @mock_aws
    def test_vifs_on_the_same_connection(self):
        vifs = [
            {
                "virtualInterfaceId": f"dxvif-{gateway}-{number}",
                "connectionId": "dxcon-1",
                key: gateway,
            }
            for key, gateway in (
                ("virtualGatewayId", "vgw-1"),
                ("directConnectGatewayId", "dxgw-1"),
            )
            for number in (1, 2)
        ]
        with patch("botocore.client.BaseClient._make_api_call", new=_mock_vifs(vifs)):
            directconnect = DirectConnect(set_mocked_aws_provider(AWS_REGION_US_EAST_1))
        gateways = [*directconnect.vgws.values(), *directconnect.dxgws.values()]
        assert len(gateways) == 2
        for gateway in gateways:
            assert len(gateway.vifs) == 2
            assert gateway.connections == ["dxcon-1"]
