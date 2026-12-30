from importlib import import_module
from unittest.mock import MagicMock, patch

import pytest

from prowler.providers.kubernetes.services.rbac.rbac_service import (
    ClusterRole,
    ClusterRoleBinding,
    RoleRef,
    Rule,
    Subject,
)
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

CHECK_ID = "rbac_service_account_superuser_impersonation_not_granted"
MODULE = f"prowler.providers.kubernetes.services.rbac.{CHECK_ID}.{CHECK_ID}"
RBAC_API_GROUP = "rbac.authorization.k8s.io"


def role(name, *rules):
    return ClusterRole(name=name, uid=name, metadata=None, rules=list(rules))


def binding(role_name, *subjects):
    return ClusterRoleBinding(
        metadata=None,
        subjects=list(subjects),
        roleRef=RoleRef(kind="ClusterRole", name=role_name, apiGroup=RBAC_API_GROUP),
    )


def service_account(namespace, name="scanner"):
    return Subject(kind="ServiceAccount", name=name, namespace=namespace, metadata=None)


def impersonation_rule(resource, *names):
    return Rule(
        apiGroups=[""],
        resources=[resource],
        resourceNames=list(names),
        verbs=["impersonate"],
    )


def run_check(roles, bindings, *, unavailable=None):
    rbac = MagicMock()
    rbac.cluster_roles = {item.uid: item for item in roles}
    rbac.cluster_role_bindings = dict(enumerate(bindings))
    rbac.cluster_roles_unavailable = unavailable == "cluster_roles"
    rbac.cluster_role_bindings_unavailable = unavailable == "cluster_role_bindings"

    with (
        patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        patch(
            "prowler.providers.kubernetes.services.rbac.rbac_service.client.RbacAuthorizationV1Api"
        ),
        patch(f"{MODULE}.rbac_client", new=rbac),
    ):
        return getattr(import_module(MODULE), CHECK_ID)().execute()


def test_fails_when_two_cluster_role_bindings_grant_the_same_service_account():
    account = service_account("audit")
    findings = run_check(
        [
            role("user-review", impersonation_rule("users", "reviewer")),
            role("group-review", impersonation_rule("groups", "system:masters")),
        ],
        [binding("user-review", account), binding("group-review", account)],
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status == "FAIL"
    assert finding.resource_id == "ServiceAccount/audit/scanner"
    assert finding.resource_name == "audit/scanner"
    assert finding.namespace == "audit"
    assert finding.status_extended == (
        "Kubernetes ServiceAccount audit/scanner has RBAC grants for ordinary "
        "user and superuser group impersonation via ClusterRoles user-review and group-review."
    )


def test_same_account_name_in_two_namespaces_keeps_grants_separate():
    findings = run_check(
        [
            role("user-review", impersonation_rule("users", "reviewer")),
            role("group-review", impersonation_rule("groups", "system:masters")),
        ],
        [
            binding("user-review", service_account("north")),
            binding("group-review", service_account("south")),
        ],
    )

    assert {finding.resource_id: finding.status for finding in findings} == {
        "ServiceAccount/north/scanner": "PASS",
        "ServiceAccount/south/scanner": "PASS",
    }
    assert findings[0].status_extended == (
        "Kubernetes ServiceAccount north/scanner lacks the combined RBAC grants "
        "for ordinary user and superuser group impersonation."
    )


@pytest.mark.parametrize(
    ("group", "expected_status"),
    [
        ("system:authenticated", "FAIL"),
        ("system:serviceaccounts", "FAIL"),
        ("system:serviceaccounts:audit", "FAIL"),
        ("system:serviceaccounts:other", "PASS"),
    ],
)
def test_combines_canonical_user_binding_with_implicit_service_account_groups(
    group, expected_status
):
    findings = run_check(
        [
            role("inventory"),
            role("user-review", impersonation_rule("users", "reviewer")),
            role("group-review", impersonation_rule("groups", "system:masters")),
        ],
        [
            binding("inventory", service_account("audit")),
            binding(
                "user-review",
                Subject(kind="User", name="system:serviceaccount:audit:scanner"),
            ),
            binding("group-review", Subject(kind="Group", name=group)),
        ],
    )

    assert len(findings) == 1
    assert findings[0].status == expected_status


@pytest.mark.parametrize(
    "irrelevant_group_rule",
    [
        impersonation_rule("groups", "system:masters*"),
        impersonation_rule("groups", "*"),
        Rule(
            apiGroups=["authentication.k8s.io"],
            resources=["groups"],
            resourceNames=["system:masters"],
            verbs=["impersonate"],
        ),
        Rule(
            apiGroups=[""],
            resources=["groups"],
            verbs=["get"],
        ),
    ],
    ids=["prefix", "literal-wildcard", "other-api-group", "other-verb"],
)
def test_group_grant_must_cover_exact_name_in_the_legacy_api(irrelevant_group_rule):
    findings = run_check(
        [
            role(
                "review",
                impersonation_rule("users", "reviewer"),
                irrelevant_group_rule,
            )
        ],
        [binding("review", service_account("audit"))],
    )

    assert len(findings) == 1
    assert findings[0].status == "PASS"


def test_permission_for_system_identities_only_is_outside_ordinary_user_scope():
    findings = run_check(
        [
            role(
                "review",
                impersonation_rule("users", "system:serviceaccount:audit:example"),
                impersonation_rule("groups", "system:masters"),
            )
        ],
        [binding("review", service_account("audit"))],
    )

    assert len(findings) == 1
    assert findings[0].status == "PASS"


def test_unrestricted_wildcard_rule_grants_both_permissions():
    findings = run_check(
        [role("all", Rule(apiGroups=["*"], resources=["*"], verbs=["*"]))],
        [binding("all", service_account("audit"))],
    )

    assert len(findings) == 1
    assert findings[0].status == "FAIL"
    assert findings[0].status_extended.endswith("via ClusterRoles all.")


@pytest.mark.parametrize("unavailable", ["cluster_roles", "cluster_role_bindings"])
def test_unavailable_inventory_produces_no_findings(unavailable):
    assert (
        run_check(
            [role("inventory")],
            [binding("inventory", service_account("audit"))],
            unavailable=unavailable,
        )
        == []
    )


def test_unresolved_role_skips_only_the_affected_account(caplog):
    findings = run_check(
        [role("inventory")],
        [
            binding("missing-role", service_account("incomplete")),
            binding("inventory", service_account("audit")),
        ],
    )

    assert len(findings) == 1
    assert findings[0].resource_id == "ServiceAccount/audit/scanner"
    assert findings[0].status == "PASS"
    assert "ClusterRole missing-role could not be resolved." in caplog.text


def test_group_binding_without_explicit_service_accounts_produces_no_findings():
    assert (
        run_check(
            [role("inventory")],
            [
                binding(
                    "inventory", Subject(kind="Group", name="system:serviceaccounts")
                )
            ],
        )
        == []
    )


@pytest.mark.parametrize("namespace, name", [(None, "scanner"), ("audit", "")])
def test_skips_incomplete_service_account_and_checks_next_subject(namespace, name):
    findings = run_check(
        [role("inventory")],
        [
            binding(
                "inventory",
                service_account(namespace, name),
                service_account("audit"),
            )
        ],
    )

    assert len(findings) == 1
    assert findings[0].resource_id == "ServiceAccount/audit/scanner"
    assert findings[0].status == "PASS"
