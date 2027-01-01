from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.lib.logger import logger
from prowler.providers.aws.services.eks.eks_client import eks_client


class eks_cluster_uses_a_supported_version(Check):
    """Check EKS version support using AWS status or an explicit minimum version."""

    def execute(self) -> list[Check_Report_AWS]:
        """Report clusters with a known version support status or custom baseline."""
        findings = []
        minimum_version = eks_client.audit_config.get(
            "eks_cluster_oldest_version_supported"
        )

        version_statuses = (
            {} if minimum_version else eks_client.get_cluster_version_statuses()
        )

        for cluster in eks_client.clusters:
            if not cluster.version:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=cluster)
            if minimum_version:
                # An explicitly configured baseline preserves the existing custom policy.
                cluster_version = tuple(map(int, cluster.version.split(".")))
                if cluster_version < tuple(map(int, minimum_version.split("."))):
                    report.status = "FAIL"
                    report.status_extended = f"EKS cluster {cluster.name} is using version {cluster.version}. It should be at or above the configured minimum version {minimum_version}."
                else:
                    report.status = "PASS"
                    report.status_extended = f"EKS cluster {cluster.name} is using version {cluster.version} that meets the configured minimum version {minimum_version}."
            else:
                support_status = version_statuses.get(cluster.region, {}).get(
                    cluster.version
                )
                if support_status == "STANDARD_SUPPORT":
                    report.status = "PASS"
                    report.status_extended = f"EKS cluster {cluster.name} is using version {cluster.version} that is in standard support."
                elif support_status == "EXTENDED_SUPPORT":
                    report.status = "PASS"
                    report.status_extended = f"EKS cluster {cluster.name} is using version {cluster.version} that is in extended support."
                elif support_status == "UNSUPPORTED":
                    report.status = "FAIL"
                    report.status_extended = f"EKS cluster {cluster.name} is using version {cluster.version} that is no longer supported by AWS."
                else:
                    # A failed inventory was already logged by the service.
                    if cluster.region in version_statuses:
                        logger.warning(
                            f"{cluster.region} -- Support status for EKS cluster {cluster.name} version {cluster.version} is unavailable."
                        )
                    continue

            findings.append(report)

        return findings
