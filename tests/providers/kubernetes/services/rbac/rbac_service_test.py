from unittest.mock import patch

import pytest
from kubernetes.client.exceptions import ApiException

from kubernetes import client
from prowler.providers.kubernetes.services.rbac.rbac_service import Rbac
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)


def test_cluster_role_collection_preserves_resource_names():
    provider = set_mocked_kubernetes_provider()
    role = client.V1ClusterRole(
        metadata=client.V1ObjectMeta(name="test-role", uid="test-role-uid"),
        rules=[
            client.V1PolicyRule(
                api_groups=[""],
                resources=["configmaps"],
                resource_names=["example"],
                verbs=["get"],
            )
        ],
    )

    with patch(
        "prowler.providers.kubernetes.services.rbac.rbac_service.client.RbacAuthorizationV1Api"
    ) as create_api:
        create_api.return_value.list_cluster_role.return_value = (
            client.V1ClusterRoleList(items=[role])
        )
        service = Rbac(provider)

    rule = service.cluster_roles["test-role-uid"].rules[0]
    assert rule.resourceNames == ["example"]
    create_api.assert_called_once_with(provider.session.api_client)


@pytest.mark.parametrize(
    ("method", "collection"),
    [
        ("list_cluster_role", "cluster_roles"),
        ("list_cluster_role_binding", "cluster_role_bindings"),
    ],
)
def test_cluster_rbac_collection_distinguishes_empty_lists_from_forbidden(
    method, collection, caplog
):
    provider = set_mocked_kubernetes_provider()

    with patch(
        "prowler.providers.kubernetes.services.rbac.rbac_service.client.RbacAuthorizationV1Api"
    ) as create_api:
        api = create_api.return_value
        api.list_cluster_role.return_value = client.V1ClusterRoleList(items=[])
        api.list_cluster_role_binding.return_value = client.V1ClusterRoleBindingList(
            items=[]
        )
        complete = Rbac(provider)
        getattr(api, method).side_effect = ApiException(status=403, reason="Forbidden")
        incomplete = Rbac(provider)

    assert getattr(complete, collection) == getattr(incomplete, collection) == {}
    assert not getattr(complete, f"{collection}_unavailable")
    assert getattr(incomplete, f"{collection}_unavailable")
    assert f"list {collection.replace('_', '')}" in caplog.text
