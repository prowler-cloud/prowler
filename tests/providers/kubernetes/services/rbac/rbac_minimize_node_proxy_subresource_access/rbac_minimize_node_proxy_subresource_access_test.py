from types import SimpleNamespace
from unittest import mock

import pytest

from prowler.providers.kubernetes.services.rbac.rbac_service import (
    ClusterRole,
    ClusterRoleBinding,
)
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = (
    "prowler.providers.kubernetes.services.rbac."
    "rbac_minimize_node_proxy_subresource_access."
    "rbac_minimize_node_proxy_subresource_access"
)


def run_check(resource, api_group="", verb="get", empty=False):
    """Run the node proxy check against a single mocked RBAC rule."""
    client = mock.MagicMock()
    if empty:
        client.cluster_roles = {}
        client.cluster_role_bindings = {}
        return execute_check(client)
    client.cluster_roles = {
        "role": ClusterRole(
            name="reader",
            uid="role",
            metadata=SimpleNamespace(name="reader"),
            rules=[
                {
                    "apiGroups": [api_group],
                    "resources": ["pods/log", resource],
                    "verbs": [verb],
                }
            ],
        )
    }
    client.cluster_role_bindings = {
        "binding": ClusterRoleBinding(
            metadata=SimpleNamespace(name="reader"),
            subjects=[
                {
                    "kind": "User",
                    "name": "alice",
                    "namespace": None,
                    "metadata": None,
                }
            ],
            roleRef={
                "kind": "ClusterRole",
                "name": "reader",
                "apiGroup": "rbac.authorization.k8s.io",
            },
        )
    }
    return execute_check(client)


def execute_check(client):
    """Execute the node proxy check against a mocked RBAC client."""
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.rbac_client", new=client),
    ):
        from prowler.providers.kubernetes.services.rbac.rbac_minimize_node_proxy_subresource_access.rbac_minimize_node_proxy_subresource_access import (
            rbac_minimize_node_proxy_subresource_access,
        )

        return rbac_minimize_node_proxy_subresource_access().execute()


@pytest.mark.parametrize(
    "resource,api_group,verb,expected",
    [
        ("nodes/proxy", "", "get", "FAIL"),
        ("*", "", "get", "FAIL"),
        ("*/proxy", "", "get", "FAIL"),
        ("*/proxy", "*", "watch", "FAIL"),
        ("*/proxy", "apps", "get", "PASS"),
        ("*/proxy", "", "delete", "PASS"),
        ("*/status", "", "get", "PASS"),
        ("nodes/*", "", "get", "PASS"),
    ],
)
def test_node_proxy_subresource(resource, api_group, verb, expected):
    """Match explicit and wildcard subresource permissions like Kubernetes."""
    result = run_check(resource, api_group, verb)
    assert len(result) == 1
    assert result[0].status == expected
    access = "has" if expected == "FAIL" else "does not have"
    assert (
        result[0].status_extended
        == f"User or group 'alice' {access} access to the node proxy sub-resource."
    )
    assert result[0].resource_id == "User/alice"
    assert result[0].resource_name == "User:alice"
    assert result[0].namespace == "cluster-wide"


def test_no_resources():
    """Return no reports when there are no RBAC resources."""
    result = run_check("nodes/proxy", empty=True)
    assert len(result) == 0
