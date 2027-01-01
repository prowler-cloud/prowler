from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrock.bedrock_agent_client import (
    bedrock_agent_client,
)
from prowler.providers.aws.services.cloudwatch.cloudwatch_client import (
    cloudwatch_client,
)

AGENT_NAMESPACE = "AWS/Bedrock/Agents"
# Only the two Agent rate metrics are in scope: they measure how often agents
# are invoked and how often that is throttled.
AGENT_METRICS = {"InvocationCount", "InvocationThrottles"}


class cloudwatch_bedrock_agent_alarms_configured(Check):
    """Ensure Bedrock Agent invocation and throttling metrics have an alarm.

    One finding is emitted per region that holds an in-scope Bedrock Agent or
    whose agent inventory could not be listed. The alarm must be enabled and
    reference the Agent rate metric for this account, either directly or
    through a metric-math operand that feeds the returned expression.

    - PASS: An enabled alarm covers an Agent invocation or throttling metric in
      the region.
    - FAIL: The region was fully scanned and no alarm covers those metrics.
    - MANUAL: Bedrock Agents or CloudWatch alarms could not be listed, or the
      region was not scanned, so the absence of an alarm cannot be asserted.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports, one per region with agents or an agent error.
        """
        findings = []
        agent_regions = {agent.region for agent in bedrock_agent_client.agents.values()}
        agent_regions.update(bedrock_agent_client.agents_scan_errors)

        # all_metric_alarms is the unfiltered inventory: a --resource-arn scan
        # that selects an agent must still see the alarm that monitors it.
        covered_regions = {
            alarm.region
            for alarm in cloudwatch_client.all_metric_alarms or []
            if alarm.actions_enabled
            and any(
                self._covers_agent_metric(reference)
                for reference in alarm.metric_references
            )
        }

        for region in sorted(agent_regions):
            report = self._report_for_region(region)
            bedrock_error = bedrock_agent_client.agents_scan_errors.get(region)
            cloudwatch_error = cloudwatch_client.metric_alarms_scan_errors.get(region)
            if bedrock_error:
                report.status = "MANUAL"
                report.status_extended = (
                    "Cannot evaluate Bedrock Agent alarm coverage in region "
                    f"{region}: bedrock:ListAgents returned {bedrock_error}. "
                    "Check API access and retry the scan."
                )
            elif cloudwatch_error:
                report.status = "MANUAL"
                report.status_extended = (
                    "Cannot evaluate Bedrock Agent alarm coverage in region "
                    f"{region}: cloudwatch:DescribeAlarms returned "
                    f"{cloudwatch_error}. Check API access and retry the scan."
                )
            elif region not in cloudwatch_client.metric_alarms_scanned_regions:
                report.status = "MANUAL"
                report.status_extended = (
                    "Cannot evaluate Bedrock Agent alarm coverage in region "
                    f"{region}: CloudWatch alarms were not scanned."
                )
            elif region in covered_regions:
                report.status = "PASS"
                report.status_extended = (
                    "CloudWatch has an enabled alarm for Bedrock Agent invocation "
                    f"or throttling metrics in region {region}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    "CloudWatch has no enabled alarms for Bedrock Agent invocation "
                    f"or throttling metrics in region {region}."
                )
            findings.append(report)

        return findings

    @staticmethod
    def _covers_agent_metric(reference) -> bool:
        """Tell whether a metric reference covers an Agent rate signal.

        Dimensions are not required: an alarm without them aggregates every
        agent, which still covers the ones in this account. A cross-account
        reference is excluded because it watches another account's agents.

        Args:
            reference: MetricReference collected from an alarm.

        Returns:
            True for an in-account Agent invocation or throttling metric.
        """
        if reference.namespace != AGENT_NAMESPACE:
            return False
        if reference.name not in AGENT_METRICS:
            return False
        return (
            reference.account_id is None
            or reference.account_id == cloudwatch_client.audited_account
        )

    def _report_for_region(self, region: str) -> Check_Report_AWS:
        """Create the report identity for an AWS region.

        Args:
            region: AWS region being evaluated.

        Returns:
            Report populated with the check's regional resource identity.
        """
        report = Check_Report_AWS(metadata=self.metadata(), resource={})
        report.region = region
        # The finding is the regional posture, not one alarm, so the identity
        # names the evaluated control instead of a real alarm resource.
        report.resource_id = "bedrock-agent-rate-alarms"
        report.resource_arn = (
            f"arn:{cloudwatch_client.audited_partition}:cloudwatch:{region}:"
            f"{cloudwatch_client.audited_account}:alarm:bedrock-agent-rate-alarms"
        )
        return report
