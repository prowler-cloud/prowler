from typing import List

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.apigateway.apigateway_client import (
    apigateway_client,
)


class apigateway_usage_plan_throttling_configured(Check):
    """API Gateway usage plans set bounded throttle rate and burst limits."""

    def execute(self) -> List[Check_Report_AWS]:
        """Return a finding for each usage plan that covers at least one API stage."""
        findings = []
        for usage_plan in apigateway_client.usage_plans:
            # A plan attached to no API stage throttles nothing, so there is nothing to assess.
            if not usage_plan.api_stages:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=usage_plan)
            stages = ", ".join(usage_plan.api_stages)
            rate_limit = usage_plan.throttle_rate_limit
            burst_limit = usage_plan.throttle_burst_limit
            if rate_limit and rate_limit > 0 and burst_limit and burst_limit > 0:
                report.status = "PASS"
                report.status_extended = (
                    f"API Gateway usage plan {usage_plan.name} throttles API stages "
                    f"{stages} at {rate_limit:g} requests per second with a burst of {burst_limit}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"API Gateway usage plan {usage_plan.name} does not set both a "
                    f"throttle rate and burst limit for API stages {stages}."
                )
            findings.append(report)

        return findings
