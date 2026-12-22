from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.bedrock.bedrock_client import bedrock_client

HARMFUL_CONTENT_FILTER_TYPES = frozenset(
    {"HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT"}
)
PROMPT_ATTACK_FILTER_TYPE = "PROMPT_ATTACK"


def _is_active_strength(strength: str | None) -> bool:
    """Return True when a filter strength is present and not NONE."""
    return bool(strength and strength.strip().upper() != "NONE")


def _is_action_none(action: str | None) -> bool:
    """Return True when a filter action is explicitly set to NONE (detection-only)."""
    return bool(action and action.strip().upper() == "NONE")


def _prompt_attack_enforces(f) -> bool:
    """Return True when a PROMPT_ATTACK filter actively blocks prompt attacks."""
    return (
        _is_active_strength(f.input_strength)
        and f.input_enabled is not False
        and not _is_action_none(f.input_action)
    )


class bedrock_guardrail_content_and_prompt_attack_filters_enabled(Check):
    """Ensure Bedrock guardrails enforce content and prompt-attack filters.

    Evaluates CIS Amazon Web Services Foundations Benchmark v7.1.0 7.2.4:
    - PASS: contentPolicy.filters is non-empty, all five harmful-content
      filters (HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT) are configured with
      non-NONE inputStrength and outputStrength, evaluation not explicitly
      disabled (inputEnabled/outputEnabled is not False), and actions not
      explicitly set to NONE (detection-only); a PROMPT_ATTACK filter is
      configured with non-NONE inputStrength, inputEnabled not False, and
      inputAction not NONE (outputStrength is expected to be NONE); both
      blockedInputMessaging and blockedOutputsMessaging are non-empty; and the
      evaluated guardrail version is confirmed (not DRAFT/unknown).
    - FAIL: any of the criteria above is not met.
    - MANUAL: ListGuardrails failed for a Region, GetGuardrail failed for a
      guardrail, or the guardrail passed on the working DRAFT version without
      confirming the deployed version selected by workloads.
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
                missing_types = HARMFUL_CONTENT_FILTER_TYPES - {
                    f.type for f in harmful_filters
                }
                if missing_types:
                    reasons.append(
                        f"harmful-content filters are missing: {', '.join(sorted(missing_types))}"
                    )
                for f in harmful_filters:
                    if not _is_active_strength(f.input_strength):
                        strength = f.input_strength or "missing"
                        reasons.append(f"{f.type} input strength is {strength}")
                    if not _is_active_strength(f.output_strength):
                        strength = f.output_strength or "missing"
                        reasons.append(f"{f.type} output strength is {strength}")
                    if f.input_enabled is False:
                        reasons.append(f"{f.type} input evaluation is disabled")
                    if f.output_enabled is False:
                        reasons.append(f"{f.type} output evaluation is disabled")
                    if _is_action_none(f.input_action):
                        reasons.append(
                            f"{f.type} input action is NONE (detection-only)"
                        )
                    if _is_action_none(f.output_action):
                        reasons.append(
                            f"{f.type} output action is NONE (detection-only)"
                        )

                prompt_attack_filters = [
                    f
                    for f in guardrail.content_filters
                    if f.type == PROMPT_ATTACK_FILTER_TYPE
                ]
                if not prompt_attack_filters:
                    reasons.append("PROMPT_ATTACK filter is missing")
                elif not any(_prompt_attack_enforces(f) for f in prompt_attack_filters):
                    pa = prompt_attack_filters[0]
                    if not _is_active_strength(pa.input_strength):
                        strength = pa.input_strength or "missing"
                        reasons.append(f"PROMPT_ATTACK input strength is {strength}")
                    if pa.input_enabled is False:
                        reasons.append("PROMPT_ATTACK input evaluation is disabled")
                    if _is_action_none(pa.input_action):
                        reasons.append(
                            "PROMPT_ATTACK input action is NONE (detection-only)"
                        )

            if not guardrail.has_blocked_input_messaging:
                reasons.append("blockedInputMessaging is empty or missing")
            if not guardrail.has_blocked_outputs_messaging:
                reasons.append("blockedOutputsMessaging is empty or missing")

            if reasons:
                report.status = "FAIL"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} does not enforce content and prompt-attack filters in region {guardrail.region}: {'; '.join(reasons)}."
            elif not guardrail.version or guardrail.version.upper() == "DRAFT":
                version_label = guardrail.version or "unknown"
                report.status = "MANUAL"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} passes content and prompt-attack filter checks on version {version_label} in region {guardrail.region}; verify manually that the deployed guardrail version used by workloads enforces these filters."
            else:
                report.status = "PASS"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} (version {guardrail.version}) enforces content and prompt-attack filters with non-empty blocked input and output messaging in region {guardrail.region}."
            findings.append(report)

        return findings
