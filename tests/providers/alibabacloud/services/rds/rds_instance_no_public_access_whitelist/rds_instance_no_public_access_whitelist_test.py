from unittest import mock

import pytest

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


def _instance(security_ips):
    from prowler.providers.alibabacloud.services.rds.rds_service import DBInstance

    return DBInstance(
        id="db-1",
        name="db-1",
        region="cn-hangzhou",
        engine="MySQL",
        engine_version="8.0",
        status="Running",
        type="Primary",
        net_type="VPC",
        connection_mode="Standard",
        public_connection_string="",
        ssl_enabled=True,
        tde_status="Disabled",
        tde_key_id="",
        security_ips=security_ips,
        audit_log_enabled=False,
        audit_log_retention=0,
        log_connections="",
        log_disconnections="",
        log_duration="",
    )


class TestRdsInstanceNoPublicAccessWhitelist:
    @pytest.mark.parametrize(
        "security_ips,status,entry",
        [
            (["10.0.0.0/8", "0.0.0.0/0"], "FAIL", "0.0.0.0/0"),
            (["0.0.0.0"], "FAIL", "0.0.0.0"),
            (["::/0"], "FAIL", "::/0"),
            (["10.0.0.0/8", "127.0.0.1"], "PASS", None),
        ],
    )
    def test_whitelist(self, security_ips, status, entry):
        rds_client = mock.MagicMock()
        rds_client.audited_account = "1234567890"

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.rds.rds_instance_no_public_access_whitelist.rds_instance_no_public_access_whitelist.rds_client",
                new=rds_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.rds.rds_instance_no_public_access_whitelist.rds_instance_no_public_access_whitelist import (
                rds_instance_no_public_access_whitelist,
            )

            rds_client.instances = [_instance(security_ips)]

            result = rds_instance_no_public_access_whitelist().execute()

            assert len(result) == 1
            assert result[0].status == status
            if entry:
                assert f"({entry} allowed)" in result[0].status_extended

    def test_whitelist_unreadable(self):
        """An instance whose whitelist cannot be read gets no finding."""
        rds_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.rds.rds_instance_no_public_access_whitelist.rds_instance_no_public_access_whitelist.rds_client",
                new=rds_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.rds.rds_instance_no_public_access_whitelist.rds_instance_no_public_access_whitelist import (
                rds_instance_no_public_access_whitelist,
            )

            rds_client.instances = [_instance(None)]

            result = rds_instance_no_public_access_whitelist().execute()

            assert len(result) == 0
