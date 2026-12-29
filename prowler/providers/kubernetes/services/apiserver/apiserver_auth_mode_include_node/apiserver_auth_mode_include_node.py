from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.apiserver.apiserver_client import (
    apiserver_client,
)


class apiserver_auth_mode_include_node(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in apiserver_client.apiserver_pods:
            # Ignore containers without a command (for example a sidecar
            # that only sets args): they carry no API server flags. If no
            # container has a command, the check cannot decide, so it
            # emits no finding for this pod.
            commands_list = [
                container.command
                for container in pod.containers.values()
                if container.command
            ]
            if not commands_list:
                continue
            # Scan every container for --authorization-config first: it is
            # mutually exclusive with --authorization-mode (the API server
            # refuses to start with both), and the referenced file is not
            # inspected, so the check cannot decide and emits no finding.
            authorization_config = any(
                command == "--authorization-config"
                or command.startswith("--authorization-config=")
                for commands in commands_list
                for command in commands
            )
            if authorization_config:
                continue
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = (
                f"API Server authorization mode includes Node in pod {pod.name}."
            )
            node_auth_mode_set = False
            for commands in commands_list:
                node_auth_mode_set = False
                for index, command in enumerate(commands):
                    if command == "--authorization-mode":
                        # Space-separated form: the value is the next token.
                        value = commands[index + 1] if index + 1 < len(commands) else ""
                    elif command.startswith("--authorization-mode="):
                        value = command.partition("=")[2]
                    else:
                        continue
                    if "Node" in value:
                        node_auth_mode_set = True
                        break
                if not node_auth_mode_set:
                    break
            if not node_auth_mode_set:
                report.status = "FAIL"
                report.status_extended = f"API Server authorization mode does not include Node in pod {pod.name}."
            findings.append(report)
        return findings
