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
    - FAIL: any of the criteria above is not met, or the guardrail only passed
      on the working DRAFT/unknown version without confirming the deployed
      version selected by workloads.
    - Unreadable regions (`ListGuardrails` failure), failed published-version
      lookups (`ListGuardrails(guardrailIdentifier=...)` /
      `GetGuardrail(guardrailVersion=...)`), and guardrails whose details
      could not be retrieved (`GetGuardrail` failure) are skipped without
      emitting a finding, while readable guardrails continue to be evaluated.
    - When a numbered version exists, the check evaluates the highest published
      numbered version stored separately on `published_*` attributes so
      existing Bedrock checks reading the shared `DRAFT` inventory are not
      altered.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            A list of reports containing the result of the check.
        """
        findings = []

        for guardrail in bedrock_client.guardrails.values():
            if guardrail.published_detail_error:
                continue

            if guardrail.published_detail_retrieved and guardrail.published_version:
                content_filters = guardrail.published_content_filters
                has_blocked_input_messaging = (
                    guardrail.published_has_blocked_input_messaging
                )
                has_blocked_outputs_messaging = (
                    guardrail.published_has_blocked_outputs_messaging
                )
                evaluated_version = guardrail.published_version
            else:
                if not guardrail.detail_retrieved:
                    continue
                content_filters = guardrail.content_filters
                has_blocked_input_messaging = guardrail.has_blocked_input_messaging
                has_blocked_outputs_messaging = guardrail.has_blocked_outputs_messaging
                evaluated_version = guardrail.version

            report = Check_Report_AWS(metadata=self.metadata(), resource=guardrail)

            reasons = []
            if not content_filters:
                reasons.append("no content policy filters are configured")
            else:
                harmful_filters = [
                    f for f in content_filters if f.type in HARMFUL_CONTENT_FILTER_TYPES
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
                    f for f in content_filters if f.type == PROMPT_ATTACK_FILTER_TYPE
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

            if not has_blocked_input_messaging:
                reasons.append("blockedInputMessaging is empty or missing")
            if not has_blocked_outputs_messaging:
                reasons.append("blockedOutputsMessaging is empty or missing")

            if reasons:
                report.status = "FAIL"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} does not enforce content and prompt-attack filters in region {guardrail.region}: {'; '.join(reasons)}."
            elif not evaluated_version or evaluated_version.upper() == "DRAFT":
                version_label = evaluated_version or "unknown"
                report.status = "FAIL"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} passes content and prompt-attack filter checks on version {version_label} in region {guardrail.region}, but the deployed guardrail version used by workloads is unverified."
            else:
                report.status = "PASS"
                report.status_extended = f"Bedrock Guardrail {guardrail.name} (version {evaluated_version}) enforces content and prompt-attack filters with non-empty blocked input and output messaging in region {guardrail.region}."
            findings.append(report)

        return findings
