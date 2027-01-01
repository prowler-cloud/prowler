from unittest import mock

import pytest
from kubernetes.client import V1ObjectMeta

from prowler.providers.kubernetes.services.rbac.rbac_service import ClusterRole, Role
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.rbac.rbac_minimize_pod_creation_access.rbac_minimize_pod_creation_access"

POD_CREATE = {"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}
POD_READ = {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}


def run_check(cluster_roles=(), roles=()):
    rbac_client = mock.MagicMock()
    rbac_client.cluster_roles = {r.uid: r for r in cluster_roles}
    rbac_client.roles = {r.uid: r for r in roles}

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.rbac_client", new=rbac_client),
    ):
        from prowler.providers.kubernetes.services.rbac.rbac_minimize_pod_creation_access.rbac_minimize_pod_creation_access import (
            rbac_minimize_pod_creation_access,
        )

        return rbac_minimize_pod_creation_access().execute()


def make_role(model, rule):
    metadata = V1ObjectMeta(name="test-role", uid="test-uid")
    return model(uid="test-uid", name="test-role", metadata=metadata, rules=[rule])


class Test_rbac_minimize_pod_creation_access:
    def test_no_roles(self):
        assert run_check() == []

    @pytest.mark.parametrize("model", [ClusterRole, Role])
    @pytest.mark.parametrize(
        "rule, status, text",
        [
            (POD_CREATE, "FAIL", "has pod create access"),
            (POD_READ, "PASS", "does not have pod create access"),
        ],
    )
    def test_role_permissions(self, model, rule, status, text):
        role = make_role(model, rule)
        key = "cluster_roles" if model is ClusterRole else "roles"

        result = run_check(**{key: [role]})

        assert len(result) == 1
        assert result[0].status == status
        assert result[0].status_extended == f"{model.__name__} test-role {text}."
