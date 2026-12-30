from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.kafka.kafka_client import kafka_client
from prowler.providers.aws.services.kms.kms_client import kms_client


class kafka_cluster_encryption_at_rest_uses_cmk(Check):
    """Kafka clusters encrypt data at rest with a customer managed KMS key.

    - PASS: The cluster is serverless, or its KMS key is customer managed.
    - FAIL: The KMS key of the cluster is AWS managed.
    - No finding: The KMS key of the cluster is not in the KMS inventory (not
      listed, out of the audit scope or in another account) or could not be
      described, so who manages it is unknown.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports containing the result of the check.
        """
        findings = []

        for cluster in kafka_client.clusters.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=cluster)
            report.status = "FAIL"
            report.status_extended = f"Kafka cluster '{cluster.name}' does not have encryption at rest enabled with a CMK."

            # Serverless clusters always have encryption at rest enabled by default
            if cluster.kafka_version == "SERVERLESS":
                report.status = "PASS"
                report.status_extended = f"Kafka cluster '{cluster.name}' is serverless and always has encryption at rest enabled by default."
            # For provisioned clusters, check if they use a customer managed KMS key
            else:
                key_manager = next(
                    (
                        key.manager
                        for key in kms_client.keys
                        if key.arn == cluster.data_volume_kms_key_id
                    ),
                    None,
                )
                if key_manager is None:
                    continue  # key manager unknown: no finding
                if key_manager == "CUSTOMER":
                    report.status = "PASS"
                    report.status_extended = f"Kafka cluster '{cluster.name}' has encryption at rest enabled with a CMK."

            findings.append(report)

        return findings
