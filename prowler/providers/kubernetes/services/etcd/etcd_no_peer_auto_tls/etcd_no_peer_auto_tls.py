from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.etcd.etcd_client import etcd_client
from prowler.providers.kubernetes.services.etcd.lib.flags import is_flag_enabled


class etcd_no_peer_auto_tls(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in etcd_client.etcd_pods:
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Etcd is not using automatically generated self-signed certificates for peer TLS connections in pod {pod.name}."
            for container in pod.containers.values():
                if is_flag_enabled(container.command, "--peer-auto-tls"):
                    report.status = "FAIL"
                    report.status_extended = f"Etcd is using automatically generated self-signed certificates for TLS connections in pod {pod.name}."
                    break
            findings.append(report)
        return findings
