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
  // The MCP serializer omits empty status_extended and null delta/muted, so
  // accept the omitted keys and normalize them to the comparison defaults.
  status_extended: z.string().optional().default(""),
  delta: z.enum(FINDING_DELTAS).nullable().optional().default(null),
  muted: z.boolean().nullable().optional().default(null),
});

const verifyFindingsInputSchema = z.object({
  before: z
    .array(findingSchema)
    .describe(
      "Baseline findings list captured before the remediation: the findings array extracted from the prowler_search_security_findings result, rows unchanged",
    ),
  after: z
    .array(findingSchema)
    .describe(
      "Post-scan findings list captured after the remediation, from the exact same query: the findings array extracted from the result, rows unchanged",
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

Pass the baseline findings list captured before the fix (before) and the findings list from a scan executed after the fix (after). Both lists must come from prowler_search_security_findings run with the exact same query, so the comparison is sound: same filters (including status: [] for all statuses — omitting status defaults to FAIL, which would hide a finding that turned PASS), same scope, fetching every page needed so all target uids are covered.

prowler_search_security_findings returns an object with a findings array plus pagination metadata, not a bare array. Extract that findings array and pass its rows unchanged as before/after; merge rows across pages when fetching more than one page, and report the comparison incomplete rather than absent when a target uid cannot be located after checking the pages.

The after list comes from the latest-scan findings query (the search tool has no scan filter). Before fetching it, re-check that the post-fix scan you verified is still the latest completed scan for its provider; if a newer completed post-fix scan replaced it, treat that scan as the checked one. Do not claim the rows were filtered by scan id.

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
