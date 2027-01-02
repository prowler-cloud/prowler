from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.apiserver.apiserver_client import (
    apiserver_client,
)


class apiserver_deny_service_external_ips(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in apiserver_client.apiserver_pods:
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"API Server has DenyServiceExternalIPs admission controller enabled in pod {pod.name}."
            deny_service_external_ips = False
            for container in pod.containers.values():
                deny_service_external_ips = False
                commands = container.command or []
                for index, command in enumerate(commands):
                    # Support both "--flag=value" and "--flag value" forms
                    if command.startswith("--enable-admission-plugins="):
                        plugins = command.split("=", 1)[1]
                    elif command == "--enable-admission-plugins" and index + 1 < len(
                        commands
                    ):
                        plugins = commands[index + 1]
                    else:
                        continue
                    if "DenyServiceExternalIPs" in [
                        plugin.strip() for plugin in plugins.split(",")
                    ]:
                        deny_service_external_ips = True
                if not deny_service_external_ips:
                    break
            if not deny_service_external_ips:
                report.status = "FAIL"
                report.status_extended = f"API Server does not have DenyServiceExternalIPs enabled in pod {pod.name}."
            findings.append(report)
        return findings
