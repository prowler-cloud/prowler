from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrock.bedrock_client import bedrock_client

HARMFUL_CONTENT_FILTER_TYPES = frozenset(
    {"HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT"}
)
PROMPT_ATTACK_FILTER_TYPE = "PROMPT_ATTACK"


def _is_active_strength(strength: str | None) -> bool:
    """Return True when a filter strength is present and not NONE."""
    return bool(strength and strength.strip().upper() != "NONE")


class bedrock_guardrail_content_and_prompt_attack_filters_enabled(Check):
    """Ensure Bedrock guardrails enforce content and prompt-attack filters.

    Evaluates CIS Amazon Web Services Foundations Benchmark v7.1.0 7.2.4:
    - PASS: contentPolicy.filters is non-empty, at least one harmful-content
      filter (HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT) is configured and
      every configured harmful-content filter sets both inputStrength and
      outputStrength to a value other than NONE, a PROMPT_ATTACK filter is
      configured with inputStrength other than NONE (outputStrength is expected
      to be NONE), and both blockedInputMessaging and blockedOutputsMessaging
      are non-empty.
    - FAIL: any of the criteria above is not met.
    - MANUAL: ListGuardrails failed for a Region or GetGuardrail failed for a
      guardrail, so the configuration could not be retrieved.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports containing the result of the check.
        """
        findings = []

        for region, error in sorted(bedrock_client.guardrails_scan_errors.items()):
            report = Check_Report_AWS(
                metadata=self.metadata(), resource={"region": region}
            )
            report.region = region
            report.resource_id = "guardrail/unknown"
            report.resource_arn = f"arn:{bedrock_client.audited_partition}:bedrock:{region}:{bedrock_client.audited_account}:guardrail/unknown"
            report.status = "MANUAL"
            report.status_extended = f"Bedrock guardrails could not be listed in region {region} ({error}); verify manually that each one enforces content and prompt-attack filters."
            findings.append(report)

        for guardrail in bedrock_client.guardrails.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=guardrail)

            if not guardrail.detail_retrieved:
                error_detail = (
                    f" ({guardrail.detail_error})" if guardrail.detail_error else ""
                )
                report.status = "MANUAL"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} content policy could not be retrieved in region {guardrail.region}{error_detail}; verify manually that content and prompt-attack filters are enforced."
                findings.append(report)
                continue

            reasons = []
            if not guardrail.content_filters:
                reasons.append("no content policy filters are configured")
            else:
                harmful_filters = [
                    f
                    for f in guardrail.content_filters
                    if f.type in HARMFUL_CONTENT_FILTER_TYPES
                ]
                if not harmful_filters:
                    reasons.append(
                        "no harmful-content filters (HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT) are configured"
                    )
                else:
                    for f in harmful_filters:
                        if not _is_active_strength(f.input_strength):
                            strength = f.input_strength or "missing"
                            reasons.append(f"{f.type} input strength is {strength}")
                        if not _is_active_strength(f.output_strength):
                            strength = f.output_strength or "missing"
                            reasons.append(f"{f.type} output strength is {strength}")

                prompt_attack_filters = [
                    f
                    for f in guardrail.content_filters
                    if f.type == PROMPT_ATTACK_FILTER_TYPE
                ]
                if not prompt_attack_filters:
                    reasons.append("PROMPT_ATTACK filter is missing")
                elif not any(
                    _is_active_strength(f.input_strength) for f in prompt_attack_filters
                ):
                    strength = prompt_attack_filters[0].input_strength or "missing"
                    reasons.append(f"PROMPT_ATTACK input strength is {strength}")

            if not (guardrail.blocked_input_messaging or "").strip():
                reasons.append("blockedInputMessaging is empty or missing")
            if not (guardrail.blocked_outputs_messaging or "").strip():
                reasons.append("blockedOutputsMessaging is empty or missing")

            if reasons:
                report.status = "FAIL"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} does not enforce content and prompt-attack filters in region {guardrail.region}: {'; '.join(reasons)}."
            else:
                report.status = "PASS"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} enforces content and prompt-attack filters with non-empty blocked input and output messaging in region {guardrail.region}."
            findings.append(report)

        return findings
