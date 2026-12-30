from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from alibabacloud_cs20151215 import models as cs_models
from alibabacloud_rds20140815 import models as rds_models
from alibabacloud_vpc20160428 import models as vpc_models

from prowler.providers.alibabacloud.services.cs.cs_service import CS
from prowler.providers.alibabacloud.services.rds.rds_service import RDS
from prowler.providers.alibabacloud.services.vpc.vpc_service import VPC

REGION = "cn-hangzhou"


def paged(total, body, requested):
    """Answer page-numbered requests with the matching slice of `total` items."""

    def call(request):
        requested.append((request.page_number, request.page_size, request.region_id))
        start = (request.page_number - 1) * request.page_size
        return SimpleNamespace(
            body=body(range(start, min(start + request.page_size, total)), total)
        )

    return call


def rds_body(numbers, total):
    return rds_models.DescribeDBInstancesResponseBody(
        items=rds_models.DescribeDBInstancesResponseBodyItems(
            dbinstance=[
                rds_models.DescribeDBInstancesResponseBodyItemsDBInstance(
                    dbinstance_id=f"rm-{n}",
                    dbinstance_description="",
                    engine="MySQL",
                    engine_version="8.0",
                    dbinstance_status="Running",
                    dbinstance_type="Primary",
                    dbinstance_net_type="Intranet",
                    connection_mode="Standard",
                )
                for n in numbers
            ]
        ),
        total_record_count=total,
    )


def vpc_body(numbers, total):
    return vpc_models.DescribeVpcsResponseBody(
        vpcs=vpc_models.DescribeVpcsResponseBodyVpcs(
            vpc=[
                vpc_models.DescribeVpcsResponseBodyVpcsVpc(
                    vpc_id=f"vpc-{n}",
                    vpc_name="",
                    cidr_block="10.0.0.0/8",
                    description="",
                    is_default=False,
                )
                for n in numbers
            ]
        ),
        total_count=total,
    )


@pytest.mark.parametrize(
    "total, pages", [(0, [1]), (100, [1]), (101, [1, 2]), (250, [1, 2, 3])]
)
def test_rds_instances_reads_every_page(total, pages):
    rds = RDS.__new__(RDS)
    rds.audit_resources = []
    rds.instances = []
    requested = []
    client = MagicMock(region=REGION)
    client.describe_dbinstances.side_effect = paged(total, rds_body, requested)
    # Every per-instance detail call answers with no data.
    for operation in (
        "describe_dbinstance_attribute",
        "describe_dbinstance_ssl",
        "describe_dbinstance_tde",
        "describe_dbinstance_iparray_list",
        "describe_sqlcollector_policy",
        "describe_parameters",
    ):
        getattr(client, operation).return_value = SimpleNamespace(body=None)

    rds._describe_instances(client)

    assert [i.id for i in rds.instances] == [f"rm-{n}" for n in range(total)]
    assert requested == [(page, 100, REGION) for page in pages]


@pytest.mark.parametrize(
    "total, pages", [(0, [1]), (50, [1]), (51, [1, 2]), (120, [1, 2, 3])]
)
def test_vpcs_reads_every_page(total, pages):
    vpc = VPC.__new__(VPC)
    vpc.audit_resources = []
    vpc.vpcs = {}
    requested = []
    client = MagicMock(region=REGION)
    client.describe_vpcs.side_effect = paged(total, vpc_body, requested)

    vpc._describe_vpcs(client)

    assert list(vpc.vpcs) == [f"vpc-{n}" for n in range(total)]
    assert requested == [(page, 50, REGION) for page in pages]


def test_vpcs_keeps_the_pages_read_before_a_failure():
    vpc = VPC.__new__(VPC)
    vpc.audit_resources = []
    vpc.vpcs = {}
    client = MagicMock(region=REGION)
    client.describe_vpcs.side_effect = [
        SimpleNamespace(body=vpc_body(range(50), 60)),
        Exception("Forbidden"),
    ]

    vpc._describe_vpcs(client)

    assert len(vpc.vpcs) == 50


def test_ack_clusters_reads_every_page():
    def body(numbers, total):
        return cs_models.DescribeClustersV1ResponseBody(
            clusters=[
                cs_models.DescribeClustersV1ResponseBodyClusters(
                    cluster_id=f"c-{n}",
                    name=f"c-{n}",
                    region_id=REGION,
                    cluster_type="ManagedKubernetes",
                    state="running",
                )
                for n in numbers
            ],
            page_info=cs_models.DescribeClustersV1ResponseBodyPageInfo(
                total_count=total
            ),
        )

    from threading import Lock

    client = MagicMock(region=REGION)
    client.describe_clusters_v1.side_effect = paged(60, body, [])
    cs = CS.__new__(CS)
    cs.audit_resources = []
    cs.clusters = []
    cs.regional_clients = {REGION: client}
    cs._cluster_ids_lock = Lock()
    cs._seen_cluster_ids = set()
    cs._get_cluster_detail = MagicMock(return_value={"meta_data": {}})
    cs._check_cloudmonitor_enabled = MagicMock(return_value=True)
    cs._get_last_cluster_check = MagicMock(return_value=None)

    cs._describe_clusters(client)

    assert [c.id for c in cs.clusters] == [f"c-{n}" for n in range(60)]
