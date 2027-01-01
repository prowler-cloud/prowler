from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.apiserver.apiserver_client import (
    apiserver_client,
)

default_apiserver_strong_ciphers = [
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
]


class apiserver_strong_ciphers_only(Check):
    def execute(self) -> Check_Report_Kubernetes:
        findings = []
        for pod in apiserver_client.apiserver_pods:
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"API Server is configured with strong cryptographic ciphers in pod {pod.name}."
            strong_ciphers_set = False
            for container in pod.containers.values():
                strong_ciphers_set = False
                # Check if strong ciphers are set in "--tls-cipher-suites"
                commands = container.command or []
                for index, command in enumerate(commands):
                    if command == "--tls-cipher-suites":
                        value = commands[index + 1] if index + 1 < len(commands) else ""
                    elif command.startswith("--tls-cipher-suites="):
                        value = command.partition("=")[2]
                    else:
                        continue
                    configured_ciphers = set(value.split(","))
                    allowed_ciphers = set(
                        apiserver_client.audit_config.get(
                            "apiserver_strong_ciphers",
                            default_apiserver_strong_ciphers,
                        )
                    )
                    if configured_ciphers.issubset(allowed_ciphers):
                        strong_ciphers_set = True
                if not strong_ciphers_set:
                    break

            if not strong_ciphers_set:
                report.status = "FAIL"
                report.status_extended = f"API Server is not using only strong cryptographic ciphers in pod {pod.name}."

            findings.append(report)
        return findings
