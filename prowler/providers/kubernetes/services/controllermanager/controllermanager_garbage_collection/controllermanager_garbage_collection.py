import re

from prowler.lib.check.models import Check, Check_Report_Kubernetes
from prowler.providers.kubernetes.services.controllermanager.controllermanager_client import (
    controllermanager_client,
)

DEFAULT_GC_THRESHOLD = 12500
GC_THRESHOLD_FLAG = re.compile(r"--terminated-pod-gc-threshold(?:=|\s+)(\S+)")


def _is_default_threshold(value: str) -> bool:
    """Check whether a flag value is the default garbage collection threshold.

    Args:
        value: Raw value of --terminated-pod-gc-threshold.

    Returns:
        True if the value is the default, False if it is any other number or not
        a number, such as an unexpanded `$(VAR)` reference.
    """
    try:
        return int(value) == DEFAULT_GC_THRESHOLD
    except ValueError:
        return False


class controllermanager_garbage_collection(Check):
    """Check that the Controller Manager does not use the default pod GC threshold."""

    def execute(self) -> list[Check_Report_Kubernetes]:
        """Execute the check on every Controller Manager pod.

        Returns:
            One finding per pod. It is FAIL if a container sets the default
            threshold, or if no container sets the flag, since the default applies.
        """
        findings = []
        for pod in controllermanager_client.controllermanager_pods:
            report = Check_Report_Kubernetes(metadata=self.metadata(), resource=pod)
            report.status = "PASS"
            report.status_extended = f"Controller Manager has an appropriate garbage collection threshold in pod {pod.name}."
            thresholds = []
            for container in pod.containers.values():
                values = GC_THRESHOLD_FLAG.findall(" ".join(container.command or []))
                if values:
                    # When the flag is repeated, the last value is the one in use.
                    thresholds.append(values[-1])
            if not thresholds or any(map(_is_default_threshold, thresholds)):
                report.status = "FAIL"
                report.status_extended = f"Controller Manager has the default garbage collection threshold in pod {pod.name}."
            findings.append(report)
        return findings
