from unittest import mock

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


class TestEcsSecurityGroupRestrictSSHInternet:
    def test_security_group_open_to_internet_fails(self):
        ecs_client = mock.MagicMock()
        ecs_client.security_groups = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-1",
                name="sg-open",
                region="cn-hangzhou",
                arn="arn:sg/sg-1",
                ingress_rules=[
                    {
                        "ip_protocol": "tcp",
                        "source_cidr_ip": "0.0.0.0/0",
                        "port_range": "22/22",
                        "policy": "Accept",
                    }
                ],
            )
            ecs_client.security_groups = {sg.arn: sg}

            check = ecs_securitygroup_restrict_ssh_internet()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert "SSH port 22 open to the internet" in result[0].status_extended

    def test_security_group_open_to_ipv6_internet_fails(self):
        ecs_client = mock.MagicMock()
        ecs_client.security_groups = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-ipv6",
                name="sg-open",
                region="cn-hangzhou",
                arn="arn:sg/sg-ipv6",
                ingress_rules=[
                    {
                        "ip_protocol": "tcp",
                        "source_cidr_ip": "",
                        "ipv6_source_cidr_ip": "::/0",
                        "port_range": "22/22",
                        "policy": "Accept",
                    }
                ],
            )
            ecs_client.security_groups = {sg.arn: sg}

            check = ecs_securitygroup_restrict_ssh_internet()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert "SSH port 22 open to the internet" in result[0].status_extended
            assert "(::/0)" in result[0].status_extended

    def test_security_group_restricted_passes(self):
        ecs_client = mock.MagicMock()
        ecs_client.security_groups = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-2",
                name="sg-restricted",
                region="cn-hangzhou",
                arn="arn:sg/sg-2",
                ingress_rules=[
                    {
                        "ip_protocol": "tcp",
                        "source_cidr_ip": "10.0.0.0/24",
                        "port_range": "22/22",
                        "policy": "Accept",
                    }
                ],
            )
            ecs_client.security_groups = {sg.arn: sg}

            check = ecs_securitygroup_restrict_ssh_internet()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert "does not have SSH port 22 open" in result[0].status_extended

    def test_security_group_open_all_ports_ipv4_fails(self):
        ecs_client = mock.MagicMock()
        ecs_client.security_groups = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-all-ports-v4",
                name="sg-open-all-ports",
                region="cn-hangzhou",
                arn="arn:sg/sg-all-ports-v4",
                ingress_rules=[
                    {
                        "ip_protocol": "tcp",
                        "source_cidr_ip": "0.0.0.0/0",
                        "port_range": "-1/-1",
                        "policy": "Accept",
                    }
                ],
            )
            ecs_client.security_groups = {sg.arn: sg}

            check = ecs_securitygroup_restrict_ssh_internet()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "Security group sg-open-all-ports (sg-all-ports-v4) has SSH port 22 open to the internet (0.0.0.0/0)."
            )
            assert result[0].resource_id == "sg-all-ports-v4"
            assert result[0].resource_arn == "arn:sg/sg-all-ports-v4"
            assert result[0].region == "cn-hangzhou"

    def test_security_group_open_all_ports_ipv6_fails(self):
        ecs_client = mock.MagicMock()
        ecs_client.security_groups = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-all-ports-v6",
                name="sg-open-all-ports-v6",
                region="cn-hangzhou",
                arn="arn:sg/sg-all-ports-v6",
                ingress_rules=[
                    {
                        "ip_protocol": "TCP",
                        "source_cidr_ip": "",
                        "ipv6_source_cidr_ip": "::/0",
                        "port_range": "-1/-1",
                        "policy": "Accept",
                    }
                ],
            )
            ecs_client.security_groups = {sg.arn: sg}

            check = ecs_securitygroup_restrict_ssh_internet()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == "Security group sg-open-all-ports-v6 (sg-all-ports-v6) has SSH port 22 open to the internet (::/0)."
            )
            assert result[0].resource_id == "sg-all-ports-v6"
            assert result[0].resource_arn == "arn:sg/sg-all-ports-v6"
            assert result[0].region == "cn-hangzhou"

    def test_security_group_all_ports_restricted_or_dropped_passes(self):
        ecs_client = mock.MagicMock()
        ecs_client.security_groups = {}

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-all-ports-safe",
                name="sg-all-ports-safe",
                region="cn-hangzhou",
                arn="arn:sg/sg-all-ports-safe",
                ingress_rules=[
                    {
                        "ip_protocol": "TCP",
                        "source_cidr_ip": "10.0.0.0/24",
                        "port_range": "-1/-1",
                        "policy": "Accept",
                    },
                    {
                        "ip_protocol": "TCP",
                        "source_cidr_ip": "0.0.0.0/0",
                        "port_range": "-1/-1",
                        "policy": "Drop",
                    },
                    {
                        "ip_protocol": "UDP",
                        "source_cidr_ip": "0.0.0.0/0",
                        "port_range": "-1/-1",
                        "policy": "Accept",
                    },
                ],
            )
            ecs_client.security_groups = {sg.arn: sg}

            check = ecs_securitygroup_restrict_ssh_internet()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == "Security group sg-all-ports-safe (sg-all-ports-safe) does not have SSH port 22 open to the internet."
            )
            assert result[0].resource_id == "sg-all-ports-safe"
            assert result[0].resource_arn == "arn:sg/sg-all-ports-safe"
            assert result[0].region == "cn-hangzhou"

    def test_security_group_unreadable_rules(self):
        """A security group whose rules cannot be read gets no finding."""
        ecs_client = mock.MagicMock()

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_alibabacloud_provider(),
            ),
            mock.patch(
                "prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet.ecs_client",
                new=ecs_client,
            ),
        ):
            from prowler.providers.alibabacloud.services.ecs.ecs_securitygroup_restrict_ssh_internet.ecs_securitygroup_restrict_ssh_internet import (
                ecs_securitygroup_restrict_ssh_internet,
            )
            from prowler.providers.alibabacloud.services.ecs.ecs_service import (
                SecurityGroup,
            )

            sg = SecurityGroup(
                id="sg-1",
                name="sg-unreadable",
                region="cn-hangzhou",
                arn="arn:sg/sg-1",
                ingress_rules=None,
            )
            ecs_client.security_groups = {sg.arn: sg}

            result = ecs_securitygroup_restrict_ssh_internet().execute()

            assert len(result) == 0
