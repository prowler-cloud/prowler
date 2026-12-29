from types import SimpleNamespace

import pytest

from prowler.providers.oraclecloud.services.events.lib.helpers import (
    check_event_rule_has_event_types,
)

CREATE_VCN = "com.oraclecloud.virtualnetwork.createvcn"
DELETE_VCN = "com.oraclecloud.virtualnetwork.deletevcn"


class Test_check_event_rule_has_event_types:
    @pytest.mark.parametrize(
        "condition, required_event_types, expected",
        [
            (f'{{"eventType": ["{CREATE_VCN}"]}}', [CREATE_VCN], True),
            (f'{{"eventType": "{CREATE_VCN}"}}', [CREATE_VCN], True),
            (f'{{"eventType": "{CREATE_VCN}"}}', [CREATE_VCN, DELETE_VCN], False),
            (
                '{"eventType": "com.oraclecloud.virtualNetwork.*"}',
                [CREATE_VCN, DELETE_VCN],
                True,
            ),
            (
                '{"eventType": ["com.oraclecloud.*.createvcn"]}',
                [CREATE_VCN, DELETE_VCN],
                False,
            ),
            ('{"eventType": ["com.oraclecloud.objectstorage.*"]}', [CREATE_VCN], False),
            (
                '{"eventType": ["com.oraclecloud.virtualnetwork.***vcn"]}',
                [CREATE_VCN, DELETE_VCN],
                True,
            ),
            (f'{{"eventType": ["{"*" * 30}z"]}}', [CREATE_VCN], False),
            ('{"eventType": []}', [CREATE_VCN], False),
            ('{"eventType": null}', [CREATE_VCN], False),
            ("{}", [CREATE_VCN, DELETE_VCN], True),
            ("{ }", [CREATE_VCN], True),
            ('{"data": {}}', [CREATE_VCN], True),
            (f'{{"eventType": "{CREATE_VCN}", "data": {{}}}}', [CREATE_VCN], True),
            (
                f'{{"eventType": "{CREATE_VCN}", "data": {{"compartmentName": "dev"}}}}',
                [CREATE_VCN],
                False,
            ),
            ('{"data": {"compartmentName": "dev"}}', [CREATE_VCN], False),
            ('{"source": "objectstorage"}', [CREATE_VCN], False),
            ("[]", [CREATE_VCN], False),
            ("not json", [CREATE_VCN], False),
        ],
    )
    def test_event_types(self, condition, required_event_types, expected):
        has_event_types, _ = check_event_rule_has_event_types(
            SimpleNamespace(condition=condition), required_event_types
        )

        assert has_event_types is expected
