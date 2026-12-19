from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.lib.logger import logger
from prowler.providers.kubernetes.services.rbac.lib.role_permissions import (
    is_rule_allowing_permissions,
)
from prowler.providers.kubernetes.services.rbac.rbac_client import rbac_client
from prowler.providers.kubernetes.services.rbac.rbac_service import Rule

AUTHENTICATED_GROUP = "system:authenticated"
RBAC_API_GROUP = "rbac.authorization.k8s.io"


def _grants_unrestricted_pod_exec(rules: list[Rule]) -> bool | None:
    """Return whether a rule grants create on pods/exec for every Pod name."""
    has_incomplete_rule = False
    for rule in rules:
        if rule.resourceNames or not is_rule_allowing_permissions(
            [rule], ["pods/exec", "*/exec"], ["create"]
        ):
            continue
        # The shared matcher assumes the core API group when it is missing.
        if rule.apiGroups and rule.resourceNames is not None:
            return True
        has_incomplete_rule = True

    return None if has_incomplete_rule else False


class rbac_minimize_pod_exec_access(Check):
    """Audit cluster-wide grants of Pod exec permission to authenticated identities."""

    def execute(self) -> list[Check_Report_Kubernetes]:
        """Report each authenticated-group binding with enough data to assess."""
        findings = []
        roles_by_name = {role.name: role for role in rbac_client.cluster_roles.values()}
        grants_by_role: dict[str, bool | None] = {}

        for binding in rbac_client.cluster_role_bindings.values():
            if not any(
                subject.kind == "Group" and subject.name == AUTHENTICATED_GROUP
                for subject in binding.subjects
            ):
                continue

            role_ref = binding.roleRef
            if (
                role_ref.apiGroup != RBAC_API_GROUP
                or role_ref.kind != "ClusterRole"
                or not role_ref.name
            ):
                logger.warning(
                    f"ClusterRoleBinding {binding.metadata.name!r} has an invalid roleRef."
                )
                continue

            role = roles_by_name.get(role_ref.name)
            if role is None:
                logger.warning(
                    f"ClusterRoleBinding {binding.metadata.name!r} references "
                    f"ClusterRole {role_ref.name!r}, which was not collected."
                )
                continue

            if role.name not in grants_by_role:
                grants_by_role[role.name] = _grants_unrestricted_pod_exec(role.rules)
            grants_exec = grants_by_role[role.name]
            if grants_exec is None:
                logger.warning(
                    f"ClusterRole {role.name!r} has incomplete Pod exec rules."
                )
                continue

            report = Check_Report_Kubernetes(
                metadata=self.metadata(), resource=binding.metadata
            )
            report.raw = {"roleRef": role_ref.dict()}
            report.status = "FAIL" if grants_exec else "PASS"
            grant = "grants" if grants_exec else "does not grant"
            report.status_extended = (
                f"ClusterRoleBinding {binding.metadata.name!r} {grant} group "
                f"{AUTHENTICATED_GROUP!r} cluster-wide create permission on pods/exec "
                f"without Pod name restrictions through ClusterRole {role.name!r}."
            )
            findings.append(report)

        return findings
