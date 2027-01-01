from itertools import chain

from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.core.core_client import core_client


def _adds_net_raw(security_context: dict) -> bool:
    """Return whether the security context adds NET_RAW, by name or through ALL."""
    capabilities = (security_context or {}).get("capabilities") or {}
    added = capabilities.get("add") or []
    dropped = capabilities.get("drop") or []
    if "NET_RAW" in added:
        return True
    # Container runtimes apply ALL first, so a drop still removes NET_RAW
    return "ALL" in added and "NET_RAW" not in dropped and "ALL" not in dropped


class core_minimize_net_raw_capability_admission(Check):
    def execute(self) -> list[Check_Report_Kubernetes]:
        """Report whether any container in each Pod adds the NET_RAW capability."""
        findings = []
        for pod in core_client.pods.values():
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Pod {pod.name} does not have NET_RAW capability."
            for container in chain(
                (pod.containers or {}).values(),
                (pod.init_containers or {}).values(),
                (pod.ephemeral_containers or {}).values(),
            ):
                if _adds_net_raw(container.security_context):
                    report.status = "FAIL"
                    report.status_extended = f"Pod {pod.name} has NET_RAW capability in container {container.name}."
                    break

            findings.append(report)

        return findings
