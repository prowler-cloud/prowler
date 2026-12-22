from importlib import import_module
from unittest import mock

import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.rbac.rbac_service import Rbac
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

CHECK_ID = "rbac_minimize_pod_exec_access"
CHECK_MODULE = f"prowler.providers.kubernetes.services.rbac.{CHECK_ID}.{CHECK_ID}"
RBAC_GROUP = "rbac.authorization.k8s.io"


def make_binding(name="payments-debug", role_name="pod-debugger"):
    return client.V1ClusterRoleBinding(
        metadata=client.V1ObjectMeta(name=name, uid=f"{name}-uid"),
        role_ref=client.V1RoleRef(
            api_group=RBAC_GROUP, kind="ClusterRole", name=role_name
        ),
        subjects=[
            client.RbacV1Subject(
                api_group=RBAC_GROUP, kind="Group", name="system:authenticated"
            )
        ],
    )


def make_role(*rules, name="pod-debugger"):
    return client.V1ClusterRole(
        metadata=client.V1ObjectMeta(name=name, uid=f"{name}-uid"),
        rules=list(rules),
    )


def make_exec_rule(**overrides):
    fields = {"api_groups": [""], "resources": ["pods/exec"], "verbs": ["create"]}
    return client.V1PolicyRule(**(fields | overrides))


@pytest.fixture
def rbac_api():
    with mock.patch.object(client, "RbacAuthorizationV1Api", autospec=True) as api:
        rbac = api.return_value
        rbac.list_cluster_role_binding.return_value = client.V1ClusterRoleBindingList(
            items=[], metadata=client.V1ListMeta()
        )
        rbac.list_cluster_role.return_value = client.V1ClusterRoleList(
            items=[], metadata=client.V1ListMeta()
        )
        rbac.list_role_binding_for_all_namespaces.return_value = (
            client.V1RoleBindingList(items=[])
        )
        rbac.list_role_for_all_namespaces.return_value = client.V1RoleList(items=[])
        yield rbac


@pytest.fixture
def audit(rbac_api):
    provider = set_mocked_kubernetes_provider()

    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=provider,
    ):
        check_module = import_module(CHECK_MODULE)

    def run_check():
        with mock.patch.object(check_module, "rbac_client", new=Rbac(provider)):
            return getattr(check_module, CHECK_ID)().execute()

    return run_check


def test_cluster_wide_exec_grant_reports_binding(audit, rbac_api):
    binding = make_binding()
    role = make_role(make_exec_rule())
    rbac_api.list_cluster_role_binding.return_value.items = [binding]
    rbac_api.list_cluster_role.return_value.items = [role]

    [finding] = audit()

    assert finding.status == "FAIL"
    assert finding.resource_id == "payments-debug-uid"
    assert finding.resource_name == "payments-debug"
    assert finding.namespace == "cluster-wide"
    assert finding.raw == {
        "roleRef": {
            "kind": "ClusterRole",
            "name": "pod-debugger",
            "apiGroup": RBAC_GROUP,
        }
    }
    assert finding.status_extended == (
        "ClusterRoleBinding 'payments-debug' grants group 'system:authenticated' "
        "cluster-wide create permission on pods/exec without Pod name restrictions "
        "through ClusterRole 'pod-debugger'."
    )


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"resources": ["*/exec"]}, "FAIL"),
        ({"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}, "FAIL"),
        ({"resource_names": []}, "FAIL"),
        ({"resource_names": ["payments-api"]}, "PASS"),
        ({"api_groups": ["apps"]}, "PASS"),
        ({"resources": ["pods"]}, "PASS"),
        ({"resources": ["pods/*"]}, "PASS"),
        ({"verbs": ["get"]}, "PASS"),
    ],
)
def test_rule_matching(audit, rbac_api, changes, status):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]
    rbac_api.list_cluster_role.return_value.items = [
        make_role(make_exec_rule(**changes))
    ]

    [finding] = audit()

    assert finding.status == status


def test_pass_is_limited_to_the_reported_binding(audit, rbac_api):
    rbac_api.list_cluster_role_binding.return_value.items = [
        make_binding("payments-debug"),
        make_binding("payments-reader", role_name="pod-reader"),
    ]
    rbac_api.list_cluster_role.return_value.items = [
        make_role(make_exec_rule(resource_names=["payments-api"]), make_exec_rule()),
        make_role(make_exec_rule(verbs=["get"]), name="pod-reader"),
    ]

    findings = {finding.resource_id: finding for finding in audit()}

    assert findings["payments-debug-uid"].status == "FAIL"
    assert findings["payments-reader-uid"].status == "PASS"
    assert findings["payments-reader-uid"].status_extended == (
        "ClusterRoleBinding 'payments-reader' does not grant group "
        "'system:authenticated' cluster-wide create permission on pods/exec "
        "without Pod name restrictions through ClusterRole 'pod-reader'."
    )


def test_permissions_from_different_rules_do_not_combine(audit, rbac_api):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]
    rbac_api.list_cluster_role.return_value.items = [
        make_role(
            make_exec_rule(api_groups=["apps"]),
            make_exec_rule(resources=["pods"]),
            make_exec_rule(verbs=["get"]),
        )
    ]

    [finding] = audit()

    assert finding.status == "PASS"


def test_empty_cluster_role_has_no_exec_grant(audit, rbac_api):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]
    rbac_api.list_cluster_role.return_value.items = [make_role()]

    [finding] = audit()

    assert finding.status == "PASS"


def test_only_a_cluster_binding_for_the_exact_group_is_evaluated(audit, rbac_api):
    binding = make_binding()
    namespaced_binding = client.V1RoleBinding(
        metadata=client.V1ObjectMeta(
            name="payments-namespace-debug", namespace="payments", uid="namespaced-uid"
        ),
        role_ref=binding.role_ref,
        subjects=binding.subjects,
    )
    binding.subjects = [
        client.RbacV1Subject(
            api_group=RBAC_GROUP, kind="Group", name="payments-operators"
        ),
        client.RbacV1Subject(
            api_group=RBAC_GROUP, kind="User", name="system:authenticated"
        ),
    ]
    rbac_api.list_role_binding_for_all_namespaces.return_value.items = [
        namespaced_binding
    ]
    rbac_api.list_cluster_role_binding.return_value.items = [binding]
    rbac_api.list_cluster_role.return_value.items = [make_role(make_exec_rule())]

    assert audit() == []


def test_one_finding_per_cluster_binding_uid(audit, rbac_api):
    first_binding = make_binding()
    first_binding.subjects = first_binding.subjects * 2
    rbac_api.list_cluster_role_binding.return_value.items = [
        first_binding,
        make_binding("operations-debug"),
    ]
    rbac_api.list_cluster_role.return_value.items = [make_role(make_exec_rule())]

    assert [finding.resource_id for finding in audit()] == [
        "payments-debug-uid",
        "operations-debug-uid",
    ]


def test_no_bindings_returns_no_findings(audit):
    assert audit() == []


def test_unresolved_role_ref_has_no_finding(audit, rbac_api):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]

    assert audit() == []


def test_invalid_role_ref_has_no_finding(audit, rbac_api):
    binding = make_binding()
    binding.role_ref.kind = "Role"
    rbac_api.list_cluster_role_binding.return_value.items = [binding]
    rbac_api.list_cluster_role.return_value.items = [make_role(make_exec_rule())]

    assert audit() == []


def test_binding_without_uid_has_no_finding(audit, rbac_api):
    binding = make_binding()
    binding.metadata.uid = None
    rbac_api.list_cluster_role_binding.return_value.items = [binding]
    rbac_api.list_cluster_role.return_value.items = [make_role(make_exec_rule())]

    assert audit() == []


def test_potential_grant_with_missing_api_group_has_no_finding(audit, rbac_api):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]
    rbac_api.list_cluster_role.return_value.items = [
        make_role(make_exec_rule(api_groups=None))
    ]

    assert audit() == []


def test_confirmed_grant_is_reported_despite_an_incomplete_rule(audit, rbac_api):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]
    rbac_api.list_cluster_role.return_value.items = [
        make_role(make_exec_rule(api_groups=None), make_exec_rule())
    ]

    [finding] = audit()

    assert finding.status == "FAIL"


@pytest.mark.parametrize(
    "list_method", ["list_cluster_role_binding", "list_cluster_role"]
)
def test_rbac_api_forbidden_has_no_finding(audit, rbac_api, list_method):
    rbac_api.list_cluster_role_binding.return_value.items = [make_binding()]
    rbac_api.list_cluster_role.return_value.items = [make_role(make_exec_rule())]
    getattr(rbac_api, list_method).side_effect = client.exceptions.ApiException(
        status=403, reason="Forbidden"
    )

    assert audit() == []


def test_cluster_rbac_collection_follows_continuation_tokens(audit, rbac_api):
    rbac_api.list_cluster_role_binding.side_effect = [
        client.V1ClusterRoleBindingList(
            items=[], metadata=client.V1ListMeta(_continue="binding-page-two")
        ),
        client.V1ClusterRoleBindingList(items=[make_binding()]),
    ]
    rbac_api.list_cluster_role.side_effect = [
        client.V1ClusterRoleList(
            items=[], metadata=client.V1ListMeta(_continue="role-page-two")
        ),
        client.V1ClusterRoleList(items=[make_role(make_exec_rule())]),
    ]

    [finding] = audit()

    assert finding.status == "FAIL"
    rbac_api.list_cluster_role_binding.assert_called_with(_continue="binding-page-two")
    rbac_api.list_cluster_role.assert_called_with(_continue="role-page-two")


def test_incomplete_binding_list_has_no_finding(audit, rbac_api):
    rbac_api.list_cluster_role_binding.side_effect = [
        client.V1ClusterRoleBindingList(
            items=[make_binding()], metadata=client.V1ListMeta(_continue="page-two")
        ),
        client.exceptions.ApiException(status=410, reason="Expired"),
    ]
    rbac_api.list_cluster_role.return_value.items = [make_role()]

    assert audit() == []
