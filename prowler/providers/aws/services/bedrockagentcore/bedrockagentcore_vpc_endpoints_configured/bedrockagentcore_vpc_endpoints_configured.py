from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_client import (
    bedrockagentcore_client,
)
from prowler.providers.aws.services.vpc.vpc_client import vpc_client

# Official AgentCore PrivateLink service suffixes, longest first so
# bedrock-agentcore.gateway is not counted as the data-plane service.
# https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/vpc-interface-endpoints.html
AGENTCORE_ENDPOINT_SERVICES = {
    "bedrock-agentcore.gateway": "AgentCore gateway",
    "bedrock-agentcore-control": "AgentCore control plane",
    "bedrock-agentcore": "AgentCore data plane",
}

# Data plane and control plane are always required. The gateway endpoint is
# added only when the region has AgentCore gateways.
REQUIRED_ENDPOINT_SERVICES = (
    "bedrock-agentcore",
    "bedrock-agentcore-control",
)
GATEWAY_ENDPOINT_SERVICE = "bedrock-agentcore.gateway"


def _matched_endpoint_service(service_name: str) -> str | None:
    """Return the AgentCore service suffix matched by a VPC endpoint service name."""
    for suffix in AGENTCORE_ENDPOINT_SERVICES:
        if service_name.endswith(f".{suffix}"):
            return suffix
    return None


def _required_endpoint_services(region: str) -> tuple[str, ...]:
    """Return the AgentCore endpoints required in a region."""
    if any(
        gateway.region == region
        for gateway in bedrockagentcore_client.gateways.values()
    ):
        return (*REQUIRED_ENDPOINT_SERVICES, GATEWAY_ENDPOINT_SERVICE)
    return REQUIRED_ENDPOINT_SERVICES


class bedrockagentcore_vpc_endpoints_configured(Check):
    """Ensure VPCs that host AgentCore runtimes have AgentCore interface endpoints.

    Evaluates each VPC that contains at least one AgentCore runtime in VPC
    network mode against the AgentCore PrivateLink services required in that
    region: data plane, control plane, and the gateway when the region has
    AgentCore gateways. Only endpoints in the ``available`` state count.
    - PASS: the VPC has an available interface endpoint for every required service.
    - FAIL: one or more required endpoints are missing or not available.
    Public-mode runtimes do not produce findings, because they are not in a customer VPC.
    Unreadable inventory (scan errors, undescribed runtimes, unresolved subnets,
    a region whose VPC endpoints could not be listed, or a region whose gateway
    inventory could not be listed when the gateway endpoint is missing) is skipped
    with no finding.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports containing the result of the check.
        """
        findings = []

        scan_error_regions = set(
            (bedrockagentcore_client.agent_runtimes_scan_errors or {}).keys()
        )
        endpoint_lookup_failed_regions = (
            vpc_client.vpc_endpoints_lookup_failed_regions or set()
        )
        gateway_scan_error_regions = set(
            (bedrockagentcore_client.gateways_scan_errors or {}).keys()
        )

        vpc_ids_to_evaluate: set[str] = set()
        for runtime in bedrockagentcore_client.agent_runtimes.values():
            if runtime.region in scan_error_regions:
                # Incomplete runtime inventory; do not emit PASS/FAIL from a
                # partial page of runtimes.
                continue
            if not runtime.detail_retrieved or runtime.network_mode is None:
                continue
            if runtime.network_mode != "VPC":
                continue

            vpc_ids = self._vpc_ids_for_runtime(runtime)
            if vpc_ids is None:
                continue
            vpc_ids_to_evaluate.update(vpc_ids)

        for vpc_id in vpc_ids_to_evaluate:
            vpc = vpc_client.vpcs.get(vpc_id)
            if not vpc:
                continue
            if vpc.region in endpoint_lookup_failed_regions:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=vpc)
            found_services = set()
            for endpoint in vpc_client.vpc_endpoints:
                if (
                    endpoint.vpc_id != vpc_id
                    or endpoint.state != "available"
                    or endpoint.type != "Interface"
                ):
                    continue
                matched = _matched_endpoint_service(endpoint.service_name)
                if matched:
                    found_services.add(matched)

            missing_services = [
                suffix
                for suffix in _required_endpoint_services(vpc.region)
                if suffix not in found_services
            ]
            # If gateway listing failed and no gateway was collected, we
            # cannot tell whether the gateway endpoint is required. Do not
            # PASS on that incomplete inventory when the endpoint is missing.
            if (
                not missing_services
                and vpc.region in gateway_scan_error_regions
                and GATEWAY_ENDPOINT_SERVICE not in found_services
            ):
                continue
            if not missing_services:
                report.status = "PASS"
                report.status_extended = (
                    f"VPC {vpc.id} has available VPC endpoints for all "
                    "required AgentCore services."
                )
            else:
                missing_labels = [
                    AGENTCORE_ENDPOINT_SERVICES[suffix] for suffix in missing_services
                ]
                report.status = "FAIL"
                report.status_extended = (
                    f"VPC {vpc.id} does not have available VPC endpoints for the "
                    f"following AgentCore services: {', '.join(missing_labels)}."
                )
            findings.append(report)

        return findings

    @staticmethod
    def _vpc_ids_for_runtime(runtime) -> set[str] | None:
        """Map a VPC-mode runtime's subnets to VPC IDs.

        Returns None when placement cannot be determined.
        """
        if not runtime.subnets:
            return None

        vpc_ids: set[str] = set()
        for subnet_id in runtime.subnets:
            subnet = vpc_client.vpc_subnets.get(subnet_id)
            if not subnet or subnet.vpc_id not in vpc_client.vpcs:
                return None
            vpc_ids.add(subnet.vpc_id)
        return vpc_ids or None
