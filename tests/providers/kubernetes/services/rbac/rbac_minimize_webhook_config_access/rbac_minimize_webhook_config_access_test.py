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
    "rbac_minimize_webhook_config_access."
    "rbac_minimize_webhook_config_access"
)
API_GROUP = "admissionregistration.k8s.io"


def execute_check(cluster_roles, cluster_role_bindings):
    """Execute the webhook configuration check against mocked RBAC data."""
    client = mock.MagicMock()
    client.cluster_roles = cluster_roles
    client.cluster_role_bindings = cluster_role_bindings
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.rbac_client", new=client),
    ):
        from prowler.providers.kubernetes.services.rbac.rbac_minimize_webhook_config_access.rbac_minimize_webhook_config_access import (
            rbac_minimize_webhook_config_access,
        )

        return rbac_minimize_webhook_config_access().execute()


def run_check(resource, verb, api_group=API_GROUP, subject_kind="User"):
    """Run the check for one subject bound to a ClusterRole with a single rule."""
    cluster_roles = {
        "role": ClusterRole(
            name="webhook-role",
            uid="role",
            metadata=SimpleNamespace(name="webhook-role"),
            rules=[
                {"apiGroups": [api_group], "resources": [resource], "verbs": [verb]}
            ],
        )
    }
    cluster_role_bindings = {
        "binding": ClusterRoleBinding(
            metadata=SimpleNamespace(name="webhook-binding"),
            subjects=[
                {
                    "kind": subject_kind,
                    "name": "alice",
                    "namespace": None,
                    "metadata": None,
                }
            ],
            roleRef={
                "kind": "ClusterRole",
                "name": "webhook-role",
                "apiGroup": "rbac.authorization.k8s.io",
            },
        )
    }
    return execute_check(cluster_roles, cluster_role_bindings)


class Test_rbac_minimize_webhook_config_access:
    def test_no_bindings(self):
        assert execute_check({}, {}) == []

    def test_service_account_is_not_evaluated(self):
        findings = run_check(
            "mutatingwebhookconfigurations", "patch", subject_kind="ServiceAccount"
        )

        assert findings == []

    @pytest.mark.parametrize(
        "resource",
        ["validatingwebhookconfigurations", "mutatingwebhookconfigurations"],
    )
    @pytest.mark.parametrize("verb", ["create", "update", "patch", "delete", "*"])
    def test_write_access(self, resource, verb):
        findings = run_check(resource, verb)

        assert len(findings) == 1
        assert findings[0].status == "FAIL"
        assert (
            findings[0].status_extended
            == "User or group 'alice' has access to create, update, or delete webhook configurations."
        )
        assert findings[0].resource_name == "User:alice"
        assert findings[0].resource_id == "User/alice"

    @pytest.mark.parametrize(
        "resource,verb,api_group",
        [
            ("mutatingwebhookconfigurations", "get", API_GROUP),
            ("mutatingwebhookconfigurations", "list", API_GROUP),
            ("mutatingwebhookconfigurations", "patch", "apps"),
            ("validatingadmissionpolicies", "patch", API_GROUP),
        ],
    )
    def test_no_write_access(self, resource, verb, api_group):
        findings = run_check(resource, verb, api_group)

        assert len(findings) == 1
        assert findings[0].status == "PASS"
        assert (
            findings[0].status_extended
            == "User or group 'alice' does not have access to create, update, or delete webhook configurations."
        )
