from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.controllermanager.controllermanager_client import (
    controllermanager_client,
)


def _rotate_kubelet_server_cert_disabled(command: list) -> bool:
    """Return True if `--feature-gates` sets RotateKubeletServerCertificate to false.

    The feature gate defaults to true, so it only counts as disabled when it is
    explicitly turned off. A later value for the gate overrides an earlier one.
    """
    disabled = False
    for argument in command or []:
        if not argument.startswith("--feature-gates="):
            continue
        for gate in argument.split("=", 1)[1].split(","):
            name, _, value = gate.partition("=")
            if name.strip() == "RotateKubeletServerCertificate":
                disabled = value.strip().lower() in ("false", "f", "0")
    return disabled


class controllermanager_rotate_kubelet_server_cert(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in controllermanager_client.controllermanager_pods:
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Controller Manager has RotateKubeletServerCertificate set to true in pod {pod.name}."
            for container in pod.containers.values():
                if _rotate_kubelet_server_cert_disabled(container.command):
                    report.status = "FAIL"
                    report.status_extended = f"Controller Manager does not have RotateKubeletServerCertificate set to true in pod {pod.name}."
                    break
            findings.append(report)
        return findings
