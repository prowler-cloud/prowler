from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


class TestRDSService:
    def test_service(self):
        alibabacloud_provider = set_mocked_alibabacloud_provider()

        with patch(
            "prowler.providers.alibabacloud.services.rds.rds_service.RDS.__init__",
            return_value=None,
        ):
            from prowler.providers.alibabacloud.services.rds.rds_service import RDS

            rds_client = RDS(alibabacloud_provider)
            rds_client.service = "rds"
            rds_client.provider = alibabacloud_provider
            rds_client.regional_clients = {}

            assert rds_client.service == "rds"
            assert rds_client.provider == alibabacloud_provider

    def test_describe_instances_sets_region_id_on_list_request(self):
        from prowler.providers.alibabacloud.services.rds import (
            rds_service as rds_service_module,
        )

        service = rds_service_module.RDS.__new__(rds_service_module.RDS)
        service.audit_resources = []
        service.instances = []

        request = SimpleNamespace(region_id=None)
        regional_client = MagicMock(region="cn-qingdao")
        regional_client.describe_dbinstances.return_value = SimpleNamespace(
            body=SimpleNamespace(items=None)
        )
        mock_models = SimpleNamespace(
            DescribeDBInstancesRequest=MagicMock(return_value=request)
        )

        with patch.object(rds_service_module, "rds_models", mock_models):
            service._describe_instances(regional_client)

        assert request.region_id == "cn-qingdao"

    def test_describe_db_instance_attribute_sets_region_id(self):
        from prowler.providers.alibabacloud.services.rds import (
            rds_service as rds_service_module,
        )

        service = rds_service_module.RDS.__new__(rds_service_module.RDS)
        request = SimpleNamespace(dbinstance_id=None, region_id=None)
        regional_client = MagicMock(region="cn-qingdao")
        regional_client.describe_dbinstance_attribute.return_value = SimpleNamespace(
            body=SimpleNamespace(items=None)
        )
        mock_models = SimpleNamespace(
            DescribeDBInstanceAttributeRequest=MagicMock(return_value=request)
        )

        with patch.object(rds_service_module, "rds_models", mock_models):
            service._describe_db_instance_attribute(regional_client, "rm-test")

        assert request.dbinstance_id == "rm-test"
        assert request.region_id == "cn-qingdao"

    def test_describe_db_instance_ip_array_reads_security_iplist(self):
        from alibabacloud_rds20140815 import models as sdk_models

        from prowler.providers.alibabacloud.services.rds import (
            rds_service as rds_service_module,
        )

        service = rds_service_module.RDS.__new__(rds_service_module.RDS)
        regional_client = MagicMock(region="cn-qingdao")
        regional_client.describe_dbinstance_iparray_list.return_value = SimpleNamespace(
            body=SimpleNamespace(
                items=SimpleNamespace(
                    dbinstance_iparray=[
                        sdk_models.DescribeDBInstanceIPArrayListResponseBodyItemsDBInstanceIPArray(
                            dbinstance_iparray_name="default",
                            security_iplist="10.0.0.0/8, 0.0.0.0/0",
                        ),
                        sdk_models.DescribeDBInstanceIPArrayListResponseBodyItemsDBInstanceIPArray(
                            dbinstance_iparray_name="ipv6",
                            security_iplist="::/0",
                            security_iptype="IPv6",
                        ),
                    ]
                )
            )
        )

        ips = service._describe_db_instance_ip_array(regional_client, "rm-test")

        assert ips == ["10.0.0.0/8", "0.0.0.0/0", "::/0"]

    @pytest.mark.parametrize(
        "tde_mode, encryption_key, expected",
        [
            (
                "Customer_Provided_Key",
                "key-custom",
                {"TDEStatus": "Enabled", "TDEKeyId": "key-custom"},
            ),
            ("Customer_Provided_Key", None, {"TDEStatus": "Enabled", "TDEKeyId": ""}),
            ("Aliyun_Generate_Key", "key-service", {"TDEStatus": "Enabled"}),
            ("Unknown", "key-unknown", {"TDEStatus": "Enabled"}),
        ],
    )
    def test_describe_db_instance_tde_reads_only_customer_keys(
        self, tde_mode, encryption_key, expected
    ):
        from alibabacloud_rds20140815 import models as sdk_models

        from prowler.providers.alibabacloud.services.rds import (
            rds_service as rds_service_module,
        )

        service = rds_service_module.RDS.__new__(rds_service_module.RDS)
        regional_client = MagicMock(region="cn-qingdao")
        regional_client.describe_dbinstance_tde.return_value = SimpleNamespace(
            body=sdk_models.DescribeDBInstanceTDEResponseBody(
                tdestatus="Enabled",
                tdemode=tde_mode,
                encryption_key=encryption_key,
            )
        )

        assert service._describe_db_instance_tde(regional_client, "rm-test") == expected

    def test_describe_db_instance_ip_array_unreadable_is_none(self):
        from prowler.providers.alibabacloud.services.rds.rds_service import RDS

        service = RDS.__new__(RDS)
        service._call_with_retries = MagicMock(side_effect=Exception("Forbidden"))

        assert (
            service._describe_db_instance_ip_array(
                MagicMock(region="cn-hangzhou"), "db-1"
            )
            is None
        )
