import pytest

from prowler.providers.alibabacloud.services.ecs.lib.security_groups import (
    is_public_cidr,
    port_in_range,
)


class TestAlibabaCloudEcsSecurityGroupsLib:
    @pytest.mark.parametrize(
        "cidr,expected",
        [
            pytest.param("0.0.0.0/0", True, id="ipv4-any"),
            pytest.param("::/0", True, id="ipv6-any"),
            pytest.param("10.0.0.0/24", False, id="private-ipv4"),
            pytest.param("", False, id="empty"),
        ],
    )
    def test_is_public_cidr(self, cidr, expected):
        assert is_public_cidr(cidr) is expected

    @pytest.mark.parametrize(
        "port_range,target_port,expected",
        [
            pytest.param("-1/-1", 22, True, id="all-ports-ssh"),
            pytest.param("-1/-1", 3389, True, id="all-ports-rdp"),
            pytest.param(" -1 / -1 ", 22, True, id="all-ports-whitespace"),
            pytest.param("22/22", 22, True, id="exact-range-match"),
            pytest.param("22/22", 3389, False, id="exact-range-mismatch"),
            pytest.param("1/65535", 22, True, id="full-numeric-range"),
            pytest.param("20/25", 22, True, id="bounded-range-match"),
            pytest.param("20/25", 80, False, id="bounded-range-mismatch"),
            pytest.param("22", 22, True, id="single-port-match"),
            pytest.param("80", 22, False, id="single-port-mismatch"),
            pytest.param("-1/100", 22, False, id="malformed-negative-start"),
            pytest.param("1/-1", 22, False, id="malformed-negative-end"),
            pytest.param("-5/-1", 22, False, id="malformed-both-negative"),
            pytest.param("-1", 22, False, id="bare-negative-one"),
            pytest.param("25/20", 22, False, id="inverted-range"),
            pytest.param("", 22, False, id="empty-string"),
            pytest.param(None, 22, False, id="none"),
            pytest.param(22, 22, False, id="non-string-int"),
            pytest.param(["-1/-1"], 22, False, id="non-string-list"),
            pytest.param("abc/def", 22, False, id="non-numeric"),
            pytest.param("1/2/3", 22, False, id="too-many-slashes"),
        ],
    )
    def test_port_in_range(self, port_range, target_port, expected):
        assert port_in_range(port_range, target_port) is expected
