from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.core.core_client import core_client


class core_pod_proc_mount_default(Check):
    """Check Pod procMount settings against the Restricted Pod Security Standard."""

    def execute(self) -> list[Check_Report_Kubernetes]:
        """Report all containers requesting an unmasked /proc mount once per Pod."""
        findings = []
        for pod in (core_client.pods or {}).values():
            if pod.os_name == "windows" or not pod.containers:
                continue

            unmasked = []
            has_unknown_setting = False
            for kind, containers in (
                ("regular", pod.containers),
                ("init", pod.init_containers),
                ("ephemeral", pod.ephemeral_containers),
            ):
                for container in (containers or {}).values():
                    proc_mount = container.security_context.get("proc_mount")
                    if proc_mount == "Unmasked":
                        unmasked.append(f"{kind}/{container.name}")
                    elif proc_mount not in (None, "Default"):
                        has_unknown_setting = True

            # A known violation is conclusive even if another value is unknown.
            if has_unknown_setting and not unmasked:
                continue

            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            if unmasked:
                report.status = "FAIL"
                report.status_extended = f"Pod {pod.name} requests an unmasked /proc mount in {', '.join(unmasked)}."
            else:
                report.status = "PASS"
                report.status_extended = f"Pod {pod.name} uses the default procMount setting for all containers."
            findings.append(report)

        return findings
