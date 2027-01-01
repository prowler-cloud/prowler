from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_client import (
    bedrockagentcore_client,
)


class bedrockagentcore_gateway_policy_engine_enforce_mode_enabled(Check):
    """Ensure Bedrock AgentCore gateways enforce tool policies via an attached Policy Engine.

    - PASS: A Policy Engine is attached to the gateway in ENFORCE mode.
    - FAIL: No Policy Engine is attached or its mode is not ENFORCE (e.g., LOG_ONLY).
    - MANUAL: Gateway details/policy configuration could not be retrieved or gateways
      could not be listed in a Region.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports containing the result of the check.
        """
        findings = []

        for region, error in sorted(
            bedrockagentcore_client.gateways_scan_errors.items()
        ):
            report = Check_Report_AWS(
                metadata=self.metadata(),
                resource={"region": region},
            )
            report.region = region
            report.resource_id = "gateway/unknown"
            report.resource_arn = (
                f"arn:{bedrockagentcore_client.audited_partition}:bedrock-agentcore:"
                f"{region}:{bedrockagentcore_client.audited_account}:gateway/unknown"
            )
            report.status = "MANUAL"
            report.status_extended = (
                f"Bedrock AgentCore gateways could not be listed in region "
                f"{region} ({error}); grant bedrock-agentcore-control:ListGateways "
                "or verify manually that every gateway has a Policy Engine attached "
                "in ENFORCE mode."
            )
            findings.append(report)

        for gateway in bedrockagentcore_client.gateways.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=gateway)

            if not gateway.detail_retrieved:
                report.status = "MANUAL"
                report.status_extended = (
                    f"Bedrock AgentCore gateway {gateway.name} details could not "
                    f"be retrieved in region {gateway.region}; verify manually that "
                    "a Policy Engine is attached in ENFORCE mode."
                )
            elif gateway.policy_engine_arn and gateway.policy_engine_mode == "ENFORCE":
                report.status = "PASS"
                report.status_extended = (
                    f"Bedrock AgentCore gateway {gateway.name} has Policy Engine "
                    f"{gateway.policy_engine_arn} attached in ENFORCE mode in "
                    f"region {gateway.region}."
                )
            elif gateway.policy_engine_arn and not gateway.policy_engine_mode:
                report.status = "MANUAL"
                report.status_extended = (
                    f"Bedrock AgentCore gateway {gateway.name} has Policy Engine "
                    f"{gateway.policy_engine_arn} attached in region {gateway.region}, "
                    "but its enforcement mode could not be determined."
                )
            elif gateway.policy_engine_mode:
                report.status = "FAIL"
                report.status_extended = (
                    f"Bedrock AgentCore gateway {gateway.name} has Policy Engine "
                    f"mode set to {gateway.policy_engine_mode} instead of ENFORCE "
                    f"in region {gateway.region}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"Bedrock AgentCore gateway {gateway.name} does not have a "
                    f"Policy Engine attached in region {gateway.region}."
                )

            findings.append(report)

        return findings
