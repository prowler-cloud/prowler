from unittest import mock

import pytest

from prowler.providers.aws.services.route53resolver.route53resolver_service import (
    FirewallRuleGroupAssociation,
    VpcFirewallConfig,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

REGION = AWS_REGION_US_EAST_1
VPC_ID = "vpc-0123456789abcdef0"
VPC_ARN = f"arn:aws:ec2:{REGION}:{AWS_ACCOUNT_NUMBER}:vpc/{VPC_ID}"
SERVICE_PATH = "prowler.providers.aws.services.route53resolver"
CHECK_NAME = "route53resolver_dns_firewall_fail_open_disabled"


def vpc_config(**overrides):
    values = {
        "id": VPC_ID,
        "arn": VPC_ARN,
        "region": REGION,
        "owner_id": AWS_ACCOUNT_NUMBER,
        "firewall_fail_open": "DISABLED",
        "associations": [
            FirewallRuleGroupAssociation(
                id="rslvr-frgassoc-1",
                firewall_rule_group_id="rslvr-frg-1",
                status="COMPLETE",
            )
        ],
        "association_collection_complete": True,
        "firewall_config_retrieved": True,
        "profile_association_state": "ABSENT",
    }
    values.update(overrides)
    return VpcFirewallConfig(**values)


def execute_check(configs):
    """Inject collected data without starting any real service collection."""
    client = mock.MagicMock()
    client.audited_account = AWS_ACCOUNT_NUMBER
    client.vpc_firewall_configs = {
        (config.region, config.id): config for config in configs
    }
    provider = set_mocked_aws_provider([REGION])
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=provider,
        ),
        mock.patch(
            f"{SERVICE_PATH}.route53resolver_service.Route53Resolver",
            return_value=client,
        ),
        mock.patch(
            f"{SERVICE_PATH}.{CHECK_NAME}.{CHECK_NAME}.route53resolver_client",
            new=client,
        ),
    ):
        from prowler.providers.aws.services.route53resolver.route53resolver_dns_firewall_fail_open_disabled.route53resolver_dns_firewall_fail_open_disabled import (
            route53resolver_dns_firewall_fail_open_disabled,
        )

        return route53resolver_dns_firewall_fail_open_disabled().execute()


@pytest.mark.parametrize(
    ("value", "status"), [("DISABLED", "PASS"), ("ENABLED", "FAIL")]
)
def test_explicit_firewall_fail_open(value, status):
    results = execute_check([vpc_config(firewall_fail_open=value)])
    assert len(results) == 1
    assert results[0].status == status
    assert results[0].status_extended == (
        f"DNS Firewall fail open is {value.lower()} for VPC {VPC_ID} "
        "with a direct rule group association and no Route 53 Profile association."
    )
    assert results[0].resource_id == VPC_ID
    assert results[0].resource_arn == VPC_ARN
    assert results[0].region == REGION


def test_no_resources():
    assert execute_check([]) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"profile_association_state": "PRESENT"},
        {"profile_association_state": "UNKNOWN"},
        {"firewall_config_retrieved": False},
        {"association_collection_complete": False},
        {"firewall_fail_open": None},
        {"firewall_fail_open": "USE_LOCAL_RESOURCE_SETTING"},
        {"firewall_fail_open": "FUTURE_VALUE"},
        {"associations": []},
        {"arn": None},
        {"owner_id": None},
        {"owner_id": "999999999999"},
        {
            "associations": [
                FirewallRuleGroupAssociation(
                    id="rslvr-frgassoc-1",
                    firewall_rule_group_id="rslvr-frg-1",
                    status="UPDATING",
                )
            ]
        },
        {
            "associations": [
                FirewallRuleGroupAssociation(
                    id="rslvr-frgassoc-1",
                    firewall_rule_group_id="rslvr-frg-1",
                    status="DELETING",
                )
            ]
        },
        {"associations": [FirewallRuleGroupAssociation(status="COMPLETE")]},
    ],
)
def test_uncertain_or_out_of_scope_vpc_never_produces_finding(overrides):
    # Even an explicit enabled setting cannot establish FAIL if the other
    # required conditions are not satisfied.
    config = vpc_config(**({"firewall_fail_open": "ENABLED"} | overrides))
    assert execute_check([config]) == []


def test_only_one_finding_per_vpc_and_other_vpcs_are_evaluated_independently():
    first = vpc_config()
    first.associations.extend(
        [
            FirewallRuleGroupAssociation(
                id="rslvr-frgassoc-2",
                firewall_rule_group_id="rslvr-frg-2",
                status="COMPLETE",
            ),
            FirewallRuleGroupAssociation(
                id="rslvr-frgassoc-3",
                firewall_rule_group_id="rslvr-frg-3",
                status="UPDATING",
            ),
        ]
    )
    other_id = "vpc-0123456789abcdef1"
    other = vpc_config(
        id=other_id, arn=VPC_ARN.replace(VPC_ID, other_id), firewall_fail_open="ENABLED"
    )
    excluded_id = "vpc-0123456789abcdef2"
    excluded = vpc_config(
        id=excluded_id,
        arn=VPC_ARN.replace(VPC_ID, excluded_id),
        profile_association_state="PRESENT",
    )
    results = execute_check([first, other, excluded])
    assert len(results) == 2
    assert {result.resource_id: result.status for result in results} == {
        VPC_ID: "PASS",
        other_id: "FAIL",
    }


def test_finding_output_retains_vpc_identity_and_resource_type():
    from prowler.lib.outputs.asff.asff import ASFF
    from prowler.lib.outputs.csv.csv import CSV
    from prowler.lib.outputs.finding import Finding
    from prowler.lib.outputs.ocsf.ocsf import OCSF

    report = execute_check([vpc_config(firewall_fail_open="ENABLED")])[0]
    provider = set_mocked_aws_provider([REGION])
    finding = Finding.generate_output(provider, report, None)
    assert finding.resource_uid == VPC_ARN
    assert finding.resource_name == VPC_ID
    assert finding.resource_type == "AwsEc2Vpc"
    assert finding.account_uid == AWS_ACCOUNT_NUMBER
    assert finding.region == REGION

    csv_finding = CSV([finding]).data[0]
    assert csv_finding["RESOURCE_UID"] == VPC_ARN
    assert csv_finding["SERVICE_NAME"] == "route53resolver"
    assert csv_finding["RESOURCE_TYPE"] == "AwsEc2Vpc"
    assert csv_finding["REGION"] == REGION

    asff_resource = ASFF([finding]).data[0].Resources[0]
    assert asff_resource.Id == VPC_ARN
    assert asff_resource.Type == "AwsEc2Vpc"
    assert asff_resource.Region == REGION

    ocsf_resource = OCSF([finding]).data[0].resources[0]
    assert ocsf_resource.uid == VPC_ARN
    assert ocsf_resource.type == "AwsEc2Vpc"
    assert ocsf_resource.region == REGION
