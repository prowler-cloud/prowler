from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_client import (
    bedrockagentcore_client,
)
from prowler.providers.aws.services.cloudwatch.logs_client import logs_client

# Delivery source log types this check requires, with the wording used in findings.
REQUIRED_LOG_TYPES = {
    "APPLICATION_LOGS": "application log delivery",
    "TRACES": "tracing",
}


class bedrockagentcore_runtime_observability_enabled(Check):
    """Ensure each Bedrock AgentCore runtime delivers application logs and traces.

    GetAgentRuntime has no logging or tracing field, and the log group AgentCore
    creates for every runtime exists whether or not anyone configured logging.
    The evidence used instead is CloudWatch Logs vended delivery: a delivery
    source (``logType`` plus ``resourceArns``) linked by a delivery
    (``deliverySourceName``) to a destination.

    - PASS: the runtime's ARN is in a delivery source with ``logType``
      APPLICATION_LOGS and in one with ``logType`` TRACES, and each of those
      sources has at least one delivery.
    - FAIL: either log type has no source linked to a delivery.
    - No finding: DescribeDeliverySources or DescribeDeliveries failed in the
      runtime's Region, so missing deliveries are unknown rather than absent.
      Likewise, if ListAgentRuntimes failed in a Region there are no runtimes
      to report on. The check never emits MANUAL.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports containing the result of the check.
        """
        findings = []

        for runtime in bedrockagentcore_client.agent_runtimes.values():
            # If the deliveries could not be read in this Region, a missing
            # delivery is unknown rather than absent. Neither PASS nor FAIL is
            # justified, so no finding is emitted (the Logs service logs the error).
            if (
                runtime.region in logs_client.delivery_sources_scan_errors
                or runtime.region in logs_client.deliveries_scan_errors
            ):
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=runtime)

            # Delivery source names are unique per Region, and a delivery
            # refers to its source by name.
            delivered_source_names = {
                delivery.delivery_source_name
                for delivery in logs_client.deliveries.values()
                if delivery.region == runtime.region
            }
            delivered_log_types = {
                source.log_type
                for source in logs_client.delivery_sources.values()
                if source.region == runtime.region
                and runtime.arn in source.resource_arns
                and source.name in delivered_source_names
            }
            missing = [
                label
                for log_type, label in REQUIRED_LOG_TYPES.items()
                if log_type not in delivered_log_types
            ]

            if not missing:
                report.status = "PASS"
                report.status_extended = f"Bedrock AgentCore runtime {runtime.name} has application log delivery and tracing enabled in region {runtime.region}."
            else:
                report.status = "FAIL"
                report.status_extended = f"Bedrock AgentCore runtime {runtime.name} does not have {' or '.join(missing)} enabled in region {runtime.region}."
            findings.append(report)

        return findings
