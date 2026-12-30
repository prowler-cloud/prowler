from unittest import mock

import pytest
from kubernetes.client import V1ObjectMeta

from prowler.providers.kubernetes.services.rbac.rbac_service import (
    ClusterRole,
    Role,
    Rule,
)
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

CHECK_MODULE = (
    "prowler.providers.kubernetes.services.rbac."
    "rbac_minimize_secret_access.rbac_minimize_secret_access"
)


@pytest.fixture
def rbac_client():
    return mock.MagicMock(cluster_roles={}, roles={})


@pytest.fixture
def check(rbac_client):
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch("kubernetes.client.RbacAuthorizationV1Api"),
        mock.patch(f"{CHECK_MODULE}.rbac_client", new=rbac_client),
    ):
        from prowler.providers.kubernetes.services.rbac.rbac_minimize_secret_access.rbac_minimize_secret_access import (
            rbac_minimize_secret_access,
        )

        yield rbac_minimize_secret_access()


@pytest.mark.parametrize(
    ("api_group", "resource", "verb", "expected_status"),
    [
        ("", "secrets", "get", "FAIL"),
        ("", "secrets", "list", "FAIL"),
        ("", "secrets", "watch", "FAIL"),
        ("*", "*", "*", "FAIL"),
        ("example.org", "*", "get", "PASS"),
        ("", "secrets", "create", "PASS"),
    ],
)
def test_cluster_role_secret_access(
    check, rbac_client, api_group, resource, verb, expected_status
):
    metadata = V1ObjectMeta(name="cluster-role", uid="cluster-role-uid")
    rbac_client.cluster_roles[metadata.uid] = ClusterRole(
        name=metadata.name,
        uid=metadata.uid,
        metadata=metadata,
        rules=[Rule(apiGroups=[api_group], resources=[resource], verbs=[verb])],
    )

    (finding,) = check.execute()

    assert finding.status == expected_status
    assert finding.status_extended == (
        "ClusterRole cluster-role has secret access."
        if expected_status == "FAIL"
        else "ClusterRole cluster-role does not have secret access."
    )
    assert finding.resource_id == metadata.uid
    assert finding.resource_name == metadata.name
    assert finding.namespace == "cluster-wide"


def test_namespaced_roles_use_their_own_rules(check, rbac_client):
    cluster_metadata = V1ObjectMeta(name="cluster-reader", uid="cluster-reader-uid")
    rbac_client.cluster_roles[cluster_metadata.uid] = ClusterRole(
        name=cluster_metadata.name,
        uid=cluster_metadata.uid,
        metadata=cluster_metadata,
        rules=[Rule(apiGroups=[""], resources=["*"], verbs=["get"])],
    )
    for name, resource in (("pod-reader", "pods"), ("secret-reader", "secrets")):
        metadata = V1ObjectMeta(name=name, uid=f"{name}-uid", namespace="default")
        rbac_client.roles[metadata.uid] = Role(
            name=metadata.name,
            uid=metadata.uid,
            metadata=metadata,
            rules=[Rule(apiGroups=[""], resources=[resource], verbs=["get"])],
        )

    findings = check.execute()

    assert len(findings) == 3
    assert {finding.resource_name: finding.status for finding in findings} == {
        "cluster-reader": "FAIL",
        "pod-reader": "PASS",
        "secret-reader": "FAIL",
    }


def test_namespaced_role_without_cluster_roles(check, rbac_client):
    metadata = V1ObjectMeta(
        name="secret-reader", uid="secret-reader-uid", namespace="default"
    )
    rbac_client.roles[metadata.uid] = Role(
        name=metadata.name,
        uid=metadata.uid,
        metadata=metadata,
        rules=[Rule(apiGroups=[""], resources=["secrets"], verbs=["list"])],
    )

    (finding,) = check.execute()

    assert finding.status == "FAIL"
    assert finding.status_extended == "Role secret-reader has secret access."
    assert finding.resource_id == metadata.uid
    assert finding.resource_name == metadata.name
    assert finding.namespace == metadata.namespace


def test_no_rbac_resources(check):
    assert not check.execute()


@pytest.mark.parametrize(
    ("name", "labels", "excluded"),
    [
        ("system:node", {"kubernetes.io/bootstrapping": "rbac-defaults"}, True),
        ("system:custom-reader", None, False),
        ("system:custom-reader", {"kubernetes.io/bootstrapping": "custom"}, False),
        ("admin", {"kubernetes.io/bootstrapping": "rbac-defaults"}, False),
        ("edit", {"kubernetes.io/bootstrapping": "rbac-defaults"}, False),
        ("cluster-admin", {"kubernetes.io/bootstrapping": "rbac-defaults"}, False),
    ],
)
def test_only_builtin_system_roles_are_excluded(
    check, rbac_client, name, labels, excluded
):
    for role_type, roles, namespace in (
        (ClusterRole, rbac_client.cluster_roles, None),
        (Role, rbac_client.roles, "default"),
    ):
        uid = f"{role_type.__name__}-uid"
        roles[uid] = role_type(
            name=name,
            uid=uid,
            metadata=V1ObjectMeta(
                name=name, uid=uid, labels=labels, namespace=namespace
            ),
            rules=[Rule(apiGroups=[""], resources=["secrets"], verbs=["get"])],
        )

    findings = check.execute()

    if excluded:
        assert not findings
    else:
        assert {finding.resource_id: finding.status for finding in findings} == {
            "ClusterRole-uid": "FAIL",
            "Role-uid": "FAIL",
        }
