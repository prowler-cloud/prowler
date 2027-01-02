from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.controllermanager.controllermanager_client import (
    controllermanager_client,
)


def _rotate_kubelet_server_cert_disabled(command: list[str] | None) -> bool:
    """Return True if `--feature-gates` sets RotateKubeletServerCertificate to false.

    The feature gate defaults to true, so it only counts as disabled when it is
    explicitly turned off. A later value for the gate overrides an earlier one.
    """
    disabled = False
    arguments = command or []
    for index, argument in enumerate(arguments):
        flag, separator, gates = argument.partition("=")
        if flag != "--feature-gates":
            continue
        if not separator:
            # `--feature-gates <value>`: the value is the next argument
            gates = "".join(arguments[index + 1 : index + 2])
        for gate in gates.split(","):
            name, _, value = gate.partition("=")
            # Kubernetes 1.31+ accepts an optional `kube:` component prefix
            name = name.strip().removeprefix("kube:").strip()
            if name == "RotateKubeletServerCertificate":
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
