from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.apiserver.apiserver_client import (
    apiserver_client,
)


class apiserver_auth_mode_not_always_allow(Check):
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
            # Scan every container for --authorization-config first: the
            # mode-based verdict below stops at the first container that
            # looks like AlwaysAllow, which would otherwise skip a later
            # API server container carrying this flag. The referenced
            # file can itself select AlwaysAllow and is not inspected,
            # so the check cannot decide and emits no finding.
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
            report.status_extended = f"API Server authorization mode is not set to AlwaysAllow in pod {pod.name}."
            always_allow_in_auth_mode = True
            for commands in commands_list:
                always_allow_in_auth_mode = True
                for index, command in enumerate(commands):
                    if command == "--authorization-mode":
                        # Space-separated form: the value is the next token.
                        value = commands[index + 1] if index + 1 < len(commands) else ""
                    elif command.startswith("--authorization-mode="):
                        value = command.partition("=")[2]
                    else:
                        continue
                    if "AlwaysAllow" in value:
                        # Fail as soon as any value carries AlwaysAllow.
                        always_allow_in_auth_mode = True
                        break
                    # Do not stop at a safe value: repeated flags
                    # accumulate (pflag StringSlice), so a later flag
                    # may still carry AlwaysAllow.
                    always_allow_in_auth_mode = False
                if always_allow_in_auth_mode:
                    break
            if always_allow_in_auth_mode:
                report.status = "FAIL"
                report.status_extended = f"API Server authorization mode is set to AlwaysAllow in pod {pod.name}."
            findings.append(report)
        return findings
