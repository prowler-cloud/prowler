from collections import defaultdict
from dataclasses import dataclass

from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.lib.logger import logger
from prowler.providers.kubernetes.services.rbac.lib.role_permissions import (
    is_rule_allowing_permissions,
)
from prowler.providers.kubernetes.services.rbac.rbac_client import rbac_client
from prowler.providers.kubernetes.services.rbac.rbac_service import ClusterRole, Subject

_RBAC_API_GROUP = "rbac.authorization.k8s.io"
_SUPERUSER_GROUP = "system:masters"
_IMPERSONATE = ("impersonate",)


@dataclass
class _Grants:
    """Retain the role names supporting a subject's determination."""

    user_role: str | None = None
    superuser_group_role: str | None = None
    unresolved_role: str | None = None

    def include(self, grants: "_Grants") -> None:
        """Combine evidence from one role or subject."""
        self.user_role = self.user_role or grants.user_role
        self.superuser_group_role = (
            self.superuser_group_role or grants.superuser_group_role
        )
        self.unresolved_role = self.unresolved_role or grants.unresolved_role


def _role_grants(role: ClusterRole) -> _Grants:
    """Summarize legacy impersonation grants from one ClusterRole."""
    grants = _Grants()
    for rule in role.rules:
        resource_names = rule.resourceNames
        if is_rule_allowing_permissions((rule,), ("users",), _IMPERSONATE) and (
            not resource_names
            or any(name and not name.startswith("system:") for name in resource_names)
        ):
            grants.user_role = role.name
        if is_rule_allowing_permissions((rule,), ("groups",), _IMPERSONATE) and (
            not resource_names or _SUPERUSER_GROUP in resource_names
        ):
            grants.superuser_group_role = role.name
    return grants


class rbac_service_account_superuser_impersonation_not_granted(Check):
    """Check combined legacy impersonation grants for bound ServiceAccounts."""

    def execute(self) -> list[Check_Report_Kubernetes]:
        """Return the effective RBAC finding for each named ServiceAccount."""
        if (
            rbac_client.cluster_roles_unavailable
            or rbac_client.cluster_role_bindings_unavailable
        ):
            return []

        role_grants = {
            role.name: _role_grants(role) for role in rbac_client.cluster_roles.values()
        }
        subject_grants: dict[tuple[str, str], _Grants] = defaultdict(_Grants)
        service_accounts: dict[str, Subject] = {}
        for binding in rbac_client.cluster_role_bindings.values():
            role_ref = binding.roleRef
            grants = None
            if role_ref.kind == "ClusterRole" and role_ref.apiGroup == _RBAC_API_GROUP:
                grants = role_grants.get(role_ref.name)
            if grants is None:
                grants = _Grants(unresolved_role=role_ref.name)

            for subject in binding.subjects:
                if subject.kind == "ServiceAccount":
                    if not subject.namespace or not subject.name:
                        continue
                    username = (
                        f"system:serviceaccount:{subject.namespace}:{subject.name}"
                    )
                    service_accounts[username] = subject
                    subject_grants[("User", username)].include(grants)
                elif subject.kind in ("User", "Group"):
                    subject_grants[(subject.kind, subject.name)].include(grants)

        findings = []
        for username, subject in service_accounts.items():
            grants = _Grants()
            grants.include(subject_grants[("User", username)])
            for group in (
                "system:authenticated",
                "system:serviceaccounts",
                f"system:serviceaccounts:{subject.namespace}",
            ):
                group_grants = subject_grants.get(("Group", group))
                if group_grants is not None:
                    grants.include(group_grants)

            account = f"{subject.namespace}/{subject.name}"
            if grants.unresolved_role:
                logger.warning(
                    f"Skipping Kubernetes ServiceAccount {account} because "
                    f"ClusterRole {grants.unresolved_role} could not be resolved."
                )
                continue

            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=subject)
            report.resource_id = f"ServiceAccount/{account}"
            report.resource_name = account
            if grants.user_role and grants.superuser_group_role:
                roles = " and ".join(
                    dict.fromkeys((grants.user_role, grants.superuser_group_role))
                )
                report.status = "FAIL"
                report.status_extended = (
                    f"Kubernetes ServiceAccount {account} has RBAC grants for ordinary "
                    f"user and superuser group impersonation via ClusterRoles {roles}."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Kubernetes ServiceAccount {account} lacks the combined RBAC grants "
                    "for ordinary user and superuser group impersonation."
                )
            findings.append(report)

        return findings
