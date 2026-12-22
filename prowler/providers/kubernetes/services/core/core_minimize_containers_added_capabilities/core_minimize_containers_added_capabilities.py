from itertools import chain

from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.core.core_client import core_client


class core_minimize_containers_added_capabilities(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in core_client.pods.values():
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Pod {pod.name} does not have added capabilities."

            containers = chain(
                (pod.containers or {}).values(),
                (pod.init_containers or {}).values(),
                (pod.ephemeral_containers or {}).values(),
            )
            for container in containers:
                if (
                    container.security_context
                    and container.security_context["capabilities"]
                    and container.security_context["capabilities"]["add"]
                ):
                    report.status = "FAIL"
                    report.status_extended = f"Pod {pod.name} has added capabilities in container {container.name}."
                    break

            findings.append(report)

        return findings
