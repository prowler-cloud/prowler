from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    mocked_api_response,
    set_mocked_aws_provider,
)

REGION = AWS_REGION_US_EAST_1
VPC_ID = "vpc-0123456789abcdef0"
OTHER_VPC_ID = "vpc-0123456789abcdef1"
VPC_ARN = f"arn:aws:ec2:{REGION}:{AWS_ACCOUNT_NUMBER}:vpc/{VPC_ID}"


def association(
    vpc_id=VPC_ID, suffix="1", status="COMPLETE", region=REGION, partition="aws"
):
    """Return a direct DNS Firewall rule group association."""
    association_id = f"rslvr-frgassoc-{suffix}"
    return {
        "Id": association_id,
        "Arn": f"arn:{partition}:route53resolver:{region}:{AWS_ACCOUNT_NUMBER}:firewall-rule-group-association/{association_id}",
        "FirewallRuleGroupId": f"rslvr-frg-{suffix}",
        "VpcId": vpc_id,
        "Status": status,
    }


def firewall_config(vpc_id=VPC_ID, fail_open="DISABLED", owner=AWS_ACCOUNT_NUMBER):
    """Return a VPC firewall configuration response."""
    return {
        "FirewallConfig": {
            "Id": "rslvr-fc-1",
            "ResourceId": vpc_id,
            "OwnerId": owner,
            "FirewallFailOpen": fail_open,
        }
    }


def profile_association(vpc_id=VPC_ID):
    """Return an association to a Profile, including a shared Profile."""
    return {
        "Id": "rpassoc-1",
        "ProfileId": "rp-1",
        "ResourceId": vpc_id,
        "OwnerId": AWS_ACCOUNT_NUMBER,
        "Status": "COMPLETE",
    }


def api_error(operation, code):
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def collect(
    responses, regions=None, audit_resources=None, enabled_regions=None, partition="aws"
):
    """Collect using real boto3 paginators and mocked API responses, never AWS."""
    from prowler.providers.aws.services.route53resolver.route53resolver_service import (
        Route53Resolver,
    )

    provider = set_mocked_aws_provider(
        regions or [REGION],
        enabled_regions=enabled_regions,
        audited_partition=partition,
        audited_account_arn=f"arn:{partition}:iam::{AWS_ACCOUNT_NUMBER}:root",
    )
    if audit_resources is not None:
        provider._audit_resources = audit_resources

    calls = []

    def mock_api_call(client, operation, parameters):
        service = client.meta.service_model.service_name
        region = client.meta.region_name
        key = (
            region,
            operation,
            parameters.get("ResourceId"),
            parameters.get("NextToken"),
        )
        calls.append(key)
        response = responses[key]
        if isinstance(response, Exception):
            raise response
        return mocked_api_response(service, operation, response)

    with patch("botocore.client.BaseClient._make_api_call", new=mock_api_call):
        resolver = Route53Resolver(provider)

    # Ensure wrong regions, unexpected calls, or unconsumed pages cannot pass.
    assert sorted(calls, key=repr) == sorted(responses, key=repr)
    return resolver


def test_collect_single_vpc():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": []
            },
        }
    )
    assert resolver.service == "route53resolver"
    assert set(resolver.vpc_firewall_configs) == {(REGION, VPC_ID)}
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert config.id == VPC_ID
    assert config.arn == VPC_ARN
    assert config.region == REGION
    assert config.owner_id == AWS_ACCOUNT_NUMBER
    assert config.firewall_fail_open == "DISABLED"
    assert config.firewall_config_retrieved
    assert config.association_collection_complete
    assert config.profile_association_state == "ABSENT"
    assert config.associations[0].id == "rslvr-frgassoc-1"
    assert config.associations[0].firewall_rule_group_id == "rslvr-frg-1"


def test_no_associations():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": []
            }
        }
    )
    assert resolver.vpc_firewall_configs == {}
    assert resolver.association_collection_complete[REGION]
    assert resolver.profile_collection_complete == {}


def test_association_and_profile_pagination_and_one_get_per_vpc():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()],
                "NextToken": "firewall-page-2",
            },
            (REGION, "ListFirewallRuleGroupAssociations", None, "firewall-page-2"): {
                "FirewallRuleGroupAssociations": [
                    association(suffix="2"),
                    association(vpc_id=OTHER_VPC_ID, suffix="3"),
                ]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "GetFirewallConfig", OTHER_VPC_ID, None): firewall_config(
                OTHER_VPC_ID, "ENABLED"
            ),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": [],
                "NextToken": "profile-page-2",
            },
            (REGION, "ListProfileAssociations", None, "profile-page-2"): {
                "ProfileAssociations": [profile_association(OTHER_VPC_ID)]
            },
        }
    )
    configs = resolver.vpc_firewall_configs
    assert len(configs) == 2
    assert len(configs[(REGION, VPC_ID)].associations) == 2
    assert configs[(REGION, VPC_ID)].profile_association_state == "ABSENT"
    assert configs[(REGION, OTHER_VPC_ID)].profile_association_state == "PRESENT"
    assert configs[(REGION, OTHER_VPC_ID)].firewall_fail_open == "ENABLED"
    assert resolver.profile_collection_complete[REGION]


@pytest.mark.parametrize("resource_id", [VPC_ID, VPC_ARN])
def test_profile_association_normalizes_vpc_id_or_arn(resource_id):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": [profile_association(resource_id)]
            },
        }
    )
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "PRESENT"
    )


def test_regions_are_independent_even_for_the_same_vpc_id():
    resolver = collect(
        {
            (region, operation, resource_id, None): response
            for region in [REGION, AWS_REGION_EU_WEST_1]
            for operation, resource_id, response in [
                (
                    "ListFirewallRuleGroupAssociations",
                    None,
                    {"FirewallRuleGroupAssociations": [association(region=region)]},
                ),
                (
                    "GetFirewallConfig",
                    VPC_ID,
                    firewall_config(
                        fail_open="ENABLED" if region == REGION else "DISABLED"
                    ),
                ),
                (
                    "ListProfileAssociations",
                    None,
                    {
                        "ProfileAssociations": (
                            [profile_association()] if region == REGION else []
                        )
                    },
                ),
            ]
        },
        regions=[REGION, AWS_REGION_EU_WEST_1],
    )
    east = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    west = resolver.vpc_firewall_configs[(AWS_REGION_EU_WEST_1, VPC_ID)]
    assert east.profile_association_state == "PRESENT"
    assert east.firewall_fail_open == "ENABLED"
    assert west.profile_association_state == "ABSENT"
    assert west.firewall_fail_open == "DISABLED"
    assert west.arn == VPC_ARN.replace(REGION, AWS_REGION_EU_WEST_1)


@pytest.mark.parametrize("code", ["AccessDeniedException", "ThrottlingException"])
def test_list_error_is_not_a_successful_empty_result(code):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): api_error(
                "ListFirewallRuleGroupAssociations", code
            )
        }
    )
    assert resolver.vpc_firewall_configs == {}
    assert not resolver.association_collection_complete[REGION]


@pytest.mark.parametrize(
    "second_page",
    [
        api_error("ListFirewallRuleGroupAssociations", "ThrottlingException"),
        {"FirewallRuleGroupAssociations": [{}]},
    ],
)
def test_partial_direct_association_collection(second_page):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [
                    association(),
                    association(OTHER_VPC_ID, suffix="2"),
                ],
                "NextToken": "page-2",
            },
            (REGION, "ListFirewallRuleGroupAssociations", None, "page-2"): second_page,
        }
    )
    assert not resolver.association_collection_complete[REGION]
    assert set(resolver.vpc_firewall_configs) == {
        (REGION, VPC_ID),
        (REGION, OTHER_VPC_ID),
    }
    for config in resolver.vpc_firewall_configs.values():
        assert config.has_active_association
        assert not config.association_collection_complete
        assert not config.firewall_config_retrieved
        assert config.arn is None


@pytest.mark.parametrize(
    "code",
    ["AccessDeniedException", "ResourceNotFoundException", "ThrottlingException"],
)
def test_firewall_config_error(code):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): api_error(
                "GetFirewallConfig", code
            ),
        }
    )
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert not config.firewall_config_retrieved
    assert config.firewall_fail_open is None
    assert config.owner_id is None
    assert config.arn is None
    assert config.profile_association_state == "UNKNOWN"


@pytest.mark.parametrize(
    "response",
    [
        {},
        {"FirewallConfig": {"ResourceId": VPC_ID, "FirewallFailOpen": "DISABLED"}},
        firewall_config(OTHER_VPC_ID),
        firewall_config(owner="1234567890xx"),
    ],
)
def test_unverified_identity_never_creates_an_arn(response):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): response,
        }
    )
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert not config.firewall_config_retrieved
    assert config.arn is None
    assert config.profile_association_state == "UNKNOWN"


def test_cross_account_vpc_does_not_assume_profile_visibility():
    owner = "999999999999"
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(owner=owner),
        }
    )
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert config.owner_id == owner
    assert config.arn == VPC_ARN.replace(AWS_ACCOUNT_NUMBER, owner)
    assert config.profile_association_state == "UNKNOWN"


@pytest.mark.parametrize("code", ["AccessDeniedException", "ThrottlingException"])
def test_profile_error_leaves_unknown(code):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): api_error(
                "ListProfileAssociations", code
            ),
        }
    )
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "UNKNOWN"
    )
    assert not resolver.profile_collection_complete[REGION]


def test_incomplete_profile_pagination_preserves_known_connection_only():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [
                    association(),
                    association(OTHER_VPC_ID, suffix="2"),
                ]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "GetFirewallConfig", OTHER_VPC_ID, None): firewall_config(
                OTHER_VPC_ID
            ),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": [profile_association()],
                "NextToken": "page-2",
            },
            (REGION, "ListProfileAssociations", None, "page-2"): api_error(
                "ListProfileAssociations", "ThrottlingException"
            ),
        }
    )
    assert not resolver.profile_collection_complete[REGION]
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "PRESENT"
    )
    assert (
        resolver.vpc_firewall_configs[(REGION, OTHER_VPC_ID)].profile_association_state
        == "UNKNOWN"
    )


@pytest.mark.parametrize("status", ["UPDATING", "DELETING", "FUTURE_STATUS"])
def test_non_complete_association_does_not_establish_active(status):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association(status=status)]
            }
        }
    )
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert not config.has_active_association
    assert not config.firewall_config_retrieved


def test_vpc_arn_filter_and_selected_region():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [
                    association(),
                    association(OTHER_VPC_ID, suffix="2"),
                ]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": []
            },
        },
        regions=[REGION, AWS_REGION_EU_WEST_1],
        enabled_regions={REGION},
        audit_resources=[VPC_ARN],
    )
    assert set(resolver.regional_clients) == {REGION}
    assert set(resolver.vpc_firewall_configs) == {(REGION, VPC_ID)}


def test_filter_uses_actual_owner_not_audited_account():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(
                owner="999999999999"
            ),
        },
        audit_resources=[VPC_ARN],
    )
    assert resolver.vpc_firewall_configs == {}


def test_unknown_profile_resource_id_blocks_definitive_absence():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": [{}]
            },
        }
    )
    assert not resolver.profile_collection_complete[REGION]
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "UNKNOWN"
    )


@pytest.mark.parametrize(
    "fail_open", ["ENABLED", "USE_LOCAL_RESOURCE_SETTING", "FUTURE_VALUE", None]
)
def test_collect_explicit_and_unknown_firewall_values(fail_open):
    response = firewall_config()
    if fail_open is None:
        del response["FirewallConfig"]["FirewallFailOpen"]
    else:
        response["FirewallConfig"]["FirewallFailOpen"] = fail_open
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): response,
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": []
            },
        }
    )
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert config.firewall_config_retrieved
    assert config.firewall_fail_open == fail_open


def test_missing_profile_list_is_not_a_confirmed_empty_list():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): {},
        }
    )
    assert not resolver.profile_collection_complete[REGION]
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "UNKNOWN"
    )


def test_missing_direct_association_list_is_not_a_confirmed_empty_list():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {},
        }
    )
    assert not resolver.association_collection_complete[REGION]
    assert resolver.vpc_firewall_configs == {}


def test_conflicting_duplicate_association_is_not_active_evidence():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [
                    association(),
                    association(status="DELETING"),
                ]
            },
        }
    )
    assert resolver.association_collection_complete[REGION]
    config = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    assert not config.association_collection_complete
    assert not config.firewall_config_retrieved


@pytest.mark.parametrize("fail_open", ["ENABLED", "DISABLED"])
def test_conflicting_duplicate_association_does_not_affect_other_vpc(fail_open):
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [
                    association(),
                    association(OTHER_VPC_ID, suffix="2"),
                ],
                "NextToken": "page-2",
            },
            (REGION, "ListFirewallRuleGroupAssociations", None, "page-2"): {
                "FirewallRuleGroupAssociations": [association(status="DELETING")]
            },
            (REGION, "GetFirewallConfig", OTHER_VPC_ID, None): firewall_config(
                OTHER_VPC_ID, fail_open
            ),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": []
            },
        }
    )
    conflicting = resolver.vpc_firewall_configs[(REGION, VPC_ID)]
    unaffected = resolver.vpc_firewall_configs[(REGION, OTHER_VPC_ID)]
    assert resolver.association_collection_complete[REGION]
    assert not conflicting.association_collection_complete
    assert not conflicting.firewall_config_retrieved
    assert unaffected.association_collection_complete
    assert unaffected.firewall_config_retrieved
    assert unaffected.firewall_fail_open == fail_open
    assert unaffected.profile_association_state == "ABSENT"
    assert unaffected.owner_id == AWS_ACCOUNT_NUMBER
    assert unaffected.arn == VPC_ARN.replace(VPC_ID, OTHER_VPC_ID)


def test_malformed_association_does_not_create_a_phantom_vpc():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [{}]
            },
        }
    )
    assert not resolver.association_collection_complete[REGION]
    assert resolver.vpc_firewall_configs == {}


def test_no_profile_client_leaves_profile_state_unknown():
    from prowler.providers.aws.aws_provider import AwsProvider

    original = AwsProvider.generate_regional_clients

    def generate_clients(provider, service):
        if service == "route53profiles":
            return {}
        return original(provider, service)

    with patch.object(AwsProvider, "generate_regional_clients", new=generate_clients):
        resolver = collect(
            {
                (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                    "FirewallRuleGroupAssociations": [association()]
                },
                (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            }
        )
    assert not resolver.profile_collection_complete[REGION]
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "UNKNOWN"
    )


def test_repeated_profile_pagination_token_keeps_absence_unknown():
    resolver = collect(
        {
            (REGION, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [association()]
            },
            (REGION, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (REGION, "ListProfileAssociations", None, None): {
                "ProfileAssociations": [],
                "NextToken": "repeated",
            },
            (REGION, "ListProfileAssociations", None, "repeated"): {
                "ProfileAssociations": [],
                "NextToken": "repeated",
            },
        }
    )
    assert not resolver.profile_collection_complete[REGION]
    assert (
        resolver.vpc_firewall_configs[(REGION, VPC_ID)].profile_association_state
        == "UNKNOWN"
    )


def test_govcloud_vpc_and_profile_arn_use_actual_partition():
    region = "us-gov-east-1"
    partition = "aws-us-gov"
    vpc_arn = f"arn:{partition}:ec2:{region}:{AWS_ACCOUNT_NUMBER}:vpc/{VPC_ID}"
    resolver = collect(
        {
            (region, "ListFirewallRuleGroupAssociations", None, None): {
                "FirewallRuleGroupAssociations": [
                    association(region=region, partition=partition)
                ]
            },
            (region, "GetFirewallConfig", VPC_ID, None): firewall_config(),
            (region, "ListProfileAssociations", None, None): {
                "ProfileAssociations": [profile_association(vpc_arn)]
            },
        },
        regions=[region],
        partition=partition,
    )
    config = resolver.vpc_firewall_configs[(region, VPC_ID)]
    assert config.arn == vpc_arn
    assert config.profile_association_state == "PRESENT"
