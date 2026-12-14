import type { SkillDefinition } from "../types";

export const verifyFixSkill: SkillDefinition = {
  metadata: {
    id: "verify-fix",
    name: "Verify Fix",
    description:
      "Verify that a security finding is actually fixed by comparing findings from before and after a remediation, using a re-scan as ground truth.",
  },
  instructions: `# Verify Fix Skill

Use this skill when the user asks to verify that a finding, check or resource was fixed after applying a remediation. Prowler's ground truth is a scan executed after the fix: never declare a finding fixed without that evidence.

## Workflow

1. **Capture the baseline**: Use \`prowler_search_security_findings\` filtered by the relevant \`check_id\` (and the provider or resource if the user narrowed the scope) with \`status: ["FAIL"]\`. Save every finding \`uid\` and keep the exact query used. This list is the "before" state.

2. **Check for a post-fix scan**: A remediation only shows up in a scan executed after the change. You cannot trigger a scan:
   - Use \`prowler_list_scans\` and \`prowler_get_scan\` to check whether a scan ran after the fix. Scan states: available, scheduled, executing, completed, failed, cancelled.
   - Compare the scan's execution time with when the remediation was applied.
   - If no completed post-fix scan exists, stop here and tell the user: state exactly what needs a re-scan and why. Ask the user to trigger a scan in Prowler or wait for the scheduled one.

3. **Re-fetch with the same query**: Once a post-fix scan has completed, run the exact same \`prowler_search_security_findings\` query as in step 1. This list is the "after" state.

4. **Compare**: Call \`verify_findings\` with both lists. Pass the specific \`uid\`s to verify if the user asked about particular findings. The comparison is deterministic and matched by \`uid\`.

5. **Report the outcome**:
   - \`verified_fixed\`: the finding is PASS after the fix - the remediation worked
   - \`still_failing\`: the finding is still FAIL - the remediation did not take effect; re-check the steps and consider whether another resource needs the same fix
   - \`regressed\`: a finding that was PASS before is FAIL now - flag it prominently and investigate what changed
   - \`unknown\`: the finding is missing from a list or needs manual verification - explain why (resource deleted, scan incomplete, status MANUAL)
   - \`newFailures\`: FAIL findings outside the verified set - summarize them as new or previously passing issues that need attention

## Guardrails

- NEVER report a fix as verified from a scan that predates the remediation.
- NEVER assume the outcome yourself; always use \`verify_findings\` so the comparison is deterministic.
- Keep the baseline and post-scan queries identical; different filters make the comparison unreliable.
- If the check applies to multiple resources, verify each affected resource separately or state which resources still fail.
`,
};
