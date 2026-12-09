from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.etcd.etcd_client import etcd_client
from prowler.providers.kubernetes.services.etcd.lib.flags import is_flag_enabled


class etcd_peer_client_cert_auth(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in etcd_client.etcd_pods:
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Etcd is configured for peer client certificate authentication in pod {pod.name}."
            for container in pod.containers.values():
                if not is_flag_enabled(container.command, "--peer-client-cert-auth"):
                    report.status = "FAIL"
                    report.status_extended = f"Etcd does not have peer client certificate authentication configured in pod {pod.name}."
                    break
            findings.append(report)
        return findings
