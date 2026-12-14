import "server-only";

import { tool } from "@langchain/core/tools";
import { addBreadcrumb } from "@sentry/nextjs";
import { z } from "zod";

import {
  FINDING_DELTAS,
  FINDING_SEVERITIES,
  FINDING_STATUSES,
  compareFindings,
} from "@/lib/lighthouse-v1/verification";

const findingSchema = z.object({
  id: z.string().describe("Prowler finding ID (UUID)"),
  uid: z
    .string()
    .describe("Stable Prowler UID used to match the same finding across scans"),
  status: z.enum(FINDING_STATUSES),
  severity: z.enum(FINDING_SEVERITIES),
  check_id: z.string(),
  status_extended: z.string(),
  delta: z.enum(FINDING_DELTAS).nullable(),
  muted: z.boolean().nullable(),
});

const verifyFindingsInputSchema = z.object({
  before: z
    .array(findingSchema)
    .describe(
      "Baseline findings list captured before the remediation, from prowler_search_security_findings",
    ),
  after: z
    .array(findingSchema)
    .describe(
      "Post-scan findings list captured after the remediation, from the exact same query",
    ),
  targetUids: z
    .array(z.string())
    .optional()
    .describe(
      "Uids of the specific findings to verify. Defaults to every FAIL finding in the baseline list.",
    ),
});

export const verifyFindings = tool(
  async ({
    before,
    after,
    targetUids,
  }: z.infer<typeof verifyFindingsInputSchema>) => {
    addBreadcrumb({
      category: "verify-findings",
      message: "verify_findings called",
      level: "info",
      data: {
        beforeCount: before.length,
        afterCount: after.length,
        hasTargets: !!targetUids,
      },
    });

    return compareFindings(before, after, targetUids);
  },
  {
    name: "verify_findings",
    description: `Compare the same set of findings from before and after a fix to verify the remediation.

Pass the baseline findings list captured before the fix (before) and the findings list from a scan executed after the fix (after). Both lists must come from prowler_search_security_findings run with the exact same query, so the comparison is sound.

Findings are matched by uid across the two lists and classified as:
- verified_fixed: PASS in the post-scan list
- still_failing: FAIL in the post-scan list
- regressed: FAIL in the post-scan list for a finding that was PASS or MANUAL before
- unknown: missing from either list, or MANUAL in the post-scan list

Returns:
- entries: one per verified finding, with the finding, the outcome and the post-scan status
- counts: how many findings fall into each outcome
- newFailures: FAIL findings in the post-scan list outside the verified set

A scan executed after the fix is required. If none exists yet, state what needs a re-scan and why instead of calling this tool.`,
    schema: verifyFindingsInputSchema,
  },
);
