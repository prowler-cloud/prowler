from datetime import UTC, datetime
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.stub import Stubber
from tasks.jobs.attack_paths import eks

ACCOUNT = "123456789012"
REGION = "us-west-2"
CLUSTER = f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/production"
USER = f"arn:aws:iam::{ACCOUNT}:user/platform/alice"
POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
ENTRY = f"arn:aws:eks:{REGION}:{ACCOUNT}:access-entry/production/user/{ACCOUNT}/alice/example"
CREATED = datetime(2026, 1, 1, tzinfo=UTC)
TARGET = {"clusterName": "production", "principalArn": USER}
FILTER = {"clusterName": "production", "associatedPolicyArn": POLICY}


@pytest.fixture
def inventory():
    graph = MagicMock()
    graph.run.return_value.data.return_value = [
        {"arn": CLUSTER, "region": REGION, "name": "production"}
    ]
    session = MagicMock()
    client = boto3.client(
        "eks",
        region_name=REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )
    session.client.return_value = client
    with Stubber(client) as stub:
        yield graph, session, stub
        stub.assert_no_pending_responses()


def _cluster():
    return {
        "arn": CLUSTER,
        "name": "production",
        "status": "ACTIVE",
        "accessConfig": {"authenticationMode": "API"},
        "resourcesVpcConfig": {
            "endpointPublicAccess": True,
            "publicAccessCidrs": ["0.0.0.0/0"],
        },
    }


def _entry():
    return {**TARGET, "accessEntryArn": ENTRY, "type": "STANDARD", "createdAt": CREATED}


@pytest.mark.parametrize(
    "mode,cidrs",
    [
        ("API", ["0.0.0.0/0"]),
        ("API_AND_CONFIG_MAP", ["::/0"]),
        ("API", ["::/0", "0.0.0.0/0"]),
    ],
)
def test_paginated_cluster_admin_access(inventory, mode, cidrs):
    graph, session, stub = inventory
    cluster = _cluster()
    cluster["accessConfig"]["authenticationMode"] = mode
    cluster["resourcesVpcConfig"]["publicAccessCidrs"] = ["10.0.0.0/8", *cidrs]
    stub.add_response("describe_cluster", {"cluster": cluster}, {"name": "production"})
    stub.add_response(
        "list_access_entries",
        {
            "accessEntries": [
                f"arn:aws:iam::{ACCOUNT}:role/admin",
                "arn:aws:iam::111111111111:user/alice",
            ],
            "nextToken": "more",
        },
        FILTER,
    )
    stub.add_response(
        "list_access_entries",
        {"accessEntries": [USER]},
        {**FILTER, "nextToken": "more"},
    )
    stub.add_response("describe_access_entry", {"accessEntry": _entry()}, TARGET)
    stub.add_response(
        "list_associated_access_policies",
        {**TARGET, "associatedAccessPolicies": [], "nextToken": "next"},
        TARGET,
    )
    stub.add_response(
        "list_associated_access_policies",
        {
            **TARGET,
            "associatedAccessPolicies": [
                {"policyArn": POLICY, "accessScope": {"type": "cluster"}}
            ],
        },
        {**TARGET, "nextToken": "next"},
    )

    assert eks.sync_access_entries(graph, session, ACCOUNT, "aws") == {}
    assert graph.run.call_count == 2
    params = graph.run.call_args.kwargs
    assert params["cluster_arn"] == CLUSTER
    assert {params["ipv4"], params["ipv6"]} - {None} == set(cidrs)
    assert params["mode"] == mode
    assert params["policy_arn"] == POLICY
    assert params["entries"] == [
        {"arn": ENTRY, "principal_arn": USER, "created_at": CREATED}
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "CREATING"},
        {"accessConfig": {"authenticationMode": "CONFIG_MAP"}},
        {"resourcesVpcConfig": {"endpointPublicAccess": False}},
        {
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "publicAccessCidrs": ["203.0.113.0/24"],
            }
        },
        {"arn": CLUSTER + "-other"},
    ],
)
def test_skip_ineligible_clusters_before_listing_entries(inventory, changes):
    graph, session, stub = inventory
    stub.add_response(
        "describe_cluster",
        {"cluster": {**_cluster(), **changes}},
        {"name": "production"},
    )

    assert eks.sync_access_entries(graph, session, ACCOUNT, "aws") == {}
    graph.run.assert_called_once_with(eks.PUBLIC_CLUSTERS, account_id=ACCOUNT)


def test_skip_foreign_cluster_without_calling_aws(inventory):
    graph, session, _ = inventory
    graph.run.return_value.data.return_value[0]["arn"] = CLUSTER.replace(
        ACCOUNT, "111111111111"
    )

    assert eks.sync_access_entries(graph, session, ACCOUNT, "aws") == {}
    session.client.assert_not_called()
    assert graph.run.call_count == 1


def _stub_user(stub, entry):
    stub.add_response(
        "describe_cluster", {"cluster": _cluster()}, {"name": "production"}
    )
    stub.add_response("list_access_entries", {"accessEntries": [USER]}, FILTER)
    stub.add_response("describe_access_entry", {"accessEntry": entry}, TARGET)


@pytest.mark.parametrize(
    "changes",
    [{"type": "EC2_LINUX"}, {"principalArn": USER + "-old"}, {"clusterName": "other"}],
)
def test_do_not_join_a_different_access_entry(inventory, changes):
    graph, session, stub = inventory
    _stub_user(stub, {**_entry(), **changes})

    eks.sync_access_entries(graph, session, ACCOUNT, "aws")

    assert graph.run.call_count == 1


@pytest.mark.parametrize(
    "policy,scope",
    [(POLICY, "namespace"), (POLICY.replace("ClusterAdmin", "Admin"), "cluster")],
)
def test_require_exact_policy_and_cluster_scope(inventory, policy, scope):
    graph, session, stub = inventory
    _stub_user(stub, _entry())
    stub.add_response(
        "list_associated_access_policies",
        {
            **TARGET,
            "associatedAccessPolicies": [
                {"policyArn": policy, "accessScope": {"type": scope}}
            ],
        },
        TARGET,
    )

    assert eks.sync_access_entries(graph, session, ACCOUNT, "aws") == {}
    assert graph.run.call_count == 1


@pytest.mark.parametrize("missing", ["createdAt", "accessEntryArn"])
def test_incomplete_entry_does_not_confirm_a_grant(inventory, missing):
    graph, session, stub = inventory
    entry = _entry()
    del entry[missing]
    _stub_user(stub, entry)

    failures = eks.sync_access_entries(graph, session, ACCOUNT, "aws")

    assert missing in failures[f"eks:access_entries:{REGION}:production"]
    assert graph.run.call_count == 1


def test_empty_entry_identifier_is_not_written(inventory):
    graph, session, stub = inventory
    _stub_user(stub, {**_entry(), "accessEntryArn": ""})

    failures = eks.sync_access_entries(graph, session, ACCOUNT, "aws")

    assert (
        "Incomplete EKS access entry"
        in failures[f"eks:access_entries:{REGION}:production"]
    )
    assert graph.run.call_count == 1


def test_mismatched_policy_principal_invalidates_inventory(inventory):
    graph, session, stub = inventory
    _stub_user(stub, _entry())
    stub.add_response(
        "list_associated_access_policies",
        {**TARGET, "principalArn": USER + "-other", "associatedAccessPolicies": []},
        TARGET,
    )

    failures = eks.sync_access_entries(graph, session, ACCOUNT, "aws")

    assert "Mismatched" in failures[f"eks:access_entries:{REGION}:production"]
    assert graph.run.call_count == 1


@pytest.mark.parametrize(
    "operation", ["list_access_entries", "list_associated_access_policies"]
)
def test_late_page_failure_discards_earlier_matches(inventory, operation):
    graph, session, stub = inventory
    stub.add_response(
        "describe_cluster", {"cluster": _cluster()}, {"name": "production"}
    )
    pages = {"list_access_entries": {}, "list_associated_access_policies": {}}
    pages[operation] = {"nextToken": "more"}
    stub.add_response(
        "list_access_entries",
        {"accessEntries": [USER], **pages["list_access_entries"]},
        FILTER,
    )
    stub.add_response("describe_access_entry", {"accessEntry": _entry()}, TARGET)
    stub.add_response(
        "list_associated_access_policies",
        {
            **TARGET,
            "associatedAccessPolicies": [
                {"policyArn": POLICY, "accessScope": {"type": "cluster"}}
            ],
            **pages["list_associated_access_policies"],
        },
        TARGET,
    )
    stub.add_client_error(operation, "ThrottlingException")

    failures = eks.sync_access_entries(graph, session, ACCOUNT, "aws")

    assert "ThrottlingException" in failures[f"eks:access_entries:{REGION}:production"]
    assert graph.run.call_count == 1


def test_permission_error_does_not_stop_other_clusters(inventory):
    graph, session, stub = inventory
    graph.run.return_value.data.return_value.insert(
        0, {"arn": CLUSTER + "-denied", "region": REGION, "name": "production-denied"}
    )
    stub.add_client_error(
        "describe_cluster",
        "AccessDeniedException",
        expected_params={"name": "production-denied"},
    )
    _stub_user(stub, _entry())
    stub.add_response(
        "list_associated_access_policies",
        {
            **TARGET,
            "associatedAccessPolicies": [
                {"policyArn": POLICY, "accessScope": {"type": "cluster"}}
            ],
        },
        TARGET,
    )

    failures = eks.sync_access_entries(graph, session, ACCOUNT, "aws")

    assert (
        "AccessDeniedException"
        in failures[f"eks:access_entries:{REGION}:production-denied"]
    )
    assert graph.run.call_count == 2
    assert graph.run.call_args.kwargs["cluster_arn"] == CLUSTER
