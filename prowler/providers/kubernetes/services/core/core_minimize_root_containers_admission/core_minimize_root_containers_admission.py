from itertools import chain

from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.core.core_client import core_client


class core_minimize_root_containers_admission(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in core_client.pods.values():
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Pod {pod.name} is not running as root user."

            pod_run_as_user = (pod.security_context or {}).get("run_as_user")
            for container in chain(
                (pod.containers or {}).values(),
                (pod.init_containers or {}).values(),
                (pod.ephemeral_containers or {}).values(),
            ):
                run_as_user = (container.security_context or {}).get("run_as_user")
                # The container value overrides the Pod value
                if run_as_user is None:
                    run_as_user = pod_run_as_user
                if run_as_user == 0:
                    report.status = "FAIL"
                    report.status_extended = f"Pod {pod.name} is running as root user in container {container.name}."
                    break

            findings.append(report)

        return findings
