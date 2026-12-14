/**
 * Pure comparison core for the verify-then-report loop: classifies findings
 * from before a fix against findings from a scan taken after the fix. The
 * same finding is matched across scans by its stable Prowler uid.
 */

export const FINDING_STATUSES = {
  FAIL: "FAIL",
  PASS: "PASS",
  MANUAL: "MANUAL",
} as const;

export type FindingStatus =
  (typeof FINDING_STATUSES)[keyof typeof FINDING_STATUSES];

export const FINDING_SEVERITIES = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
  INFORMATIONAL: "informational",
} as const;

export type FindingSeverity =
  (typeof FINDING_SEVERITIES)[keyof typeof FINDING_SEVERITIES];

export const FINDING_DELTAS = {
  NEW: "new",
  CHANGED: "changed",
} as const;

export type FindingDelta = (typeof FINDING_DELTAS)[keyof typeof FINDING_DELTAS];

/** Shape of a finding as returned by the Prowler MCP findings tools. */
export interface VerifyFinding {
  id: string;
  uid: string;
  status: FindingStatus;
  severity: FindingSeverity;
  check_id: string;
  status_extended: string;
  delta: FindingDelta | null;
  muted: boolean | null;
}

export const VERIFICATION_OUTCOMES = {
  VERIFIED_FIXED: "verified_fixed",
  STILL_FAILING: "still_failing",
  REGRESSED: "regressed",
  UNKNOWN: "unknown",
} as const;

export type VerificationOutcome =
  (typeof VERIFICATION_OUTCOMES)[keyof typeof VERIFICATION_OUTCOMES];

export const UNKNOWN_REASONS = {
  NOT_IN_BASELINE: "not present in the baseline findings",
  NOT_IN_POST_SCAN: "not present in the post-scan findings",
  MANUAL: "post-scan status is MANUAL, which requires manual verification",
} as const;

/** Classification of one verified finding. */
export interface VerifiedFinding {
  finding: VerifyFinding;
  outcome: VerificationOutcome;
  /** Post-scan status when the finding reappeared in the after list. */
  afterStatus?: FindingStatus;
  /** Why the outcome is unknown. Only set for the unknown outcome. */
  reason?: string;
}

export interface VerificationResult {
  entries: VerifiedFinding[];
  counts: Record<VerificationOutcome, number>;
  /** Post-scan FAIL findings outside the verified set. */
  newFailures: VerifyFinding[];
}

/**
 * Indexes findings by uid. The first occurrence wins so results stay
 * deterministic when a scan returns duplicates.
 */
function indexByUid(findings: VerifyFinding[]): Map<string, VerifyFinding> {
  const byUid = new Map<string, VerifyFinding>();

  for (const finding of findings) {
    if (!byUid.has(finding.uid)) {
      byUid.set(finding.uid, finding);
    }
  }

  return byUid;
}

/**
 * Compares a baseline (before) findings list against a post-scan (after)
 * list. Without explicit target uids, every baseline FAIL finding is
 * verified. Outcomes per target:
 * - verified_fixed: PASS in the post-scan list
 * - still_failing: FAIL in the post-scan list (baseline was FAIL)
 * - regressed: FAIL in the post-scan list (baseline was PASS or MANUAL)
 * - unknown: missing from either list, or MANUAL in the post-scan list
 */
export function compareFindings(
  before: VerifyFinding[],
  after: VerifyFinding[],
  targetUids?: string[],
): VerificationResult {
  const beforeByUid = indexByUid(before);
  const afterByUid = indexByUid(after);

  const explicitTargets =
    targetUids !== undefined ? new Set(targetUids) : undefined;
  const resolvedTargets = explicitTargets
    ? Array.from(explicitTargets)
    : Array.from(
        new Set(
          before
            .filter((finding) => finding.status === FINDING_STATUSES.FAIL)
            .map((finding) => finding.uid),
        ),
      );

  const entries: VerifiedFinding[] = [];

  for (const uid of resolvedTargets) {
    const baselineFinding = beforeByUid.get(uid);

    if (!baselineFinding) {
      entries.push({
        finding: { ...emptyFinding(), uid },
        outcome: VERIFICATION_OUTCOMES.UNKNOWN,
        reason: UNKNOWN_REASONS.NOT_IN_BASELINE,
      });
      continue;
    }

    const afterFinding = afterByUid.get(uid);

    if (!afterFinding) {
      entries.push({
        finding: baselineFinding,
        outcome: VERIFICATION_OUTCOMES.UNKNOWN,
        reason: UNKNOWN_REASONS.NOT_IN_POST_SCAN,
      });
      continue;
    }

    if (afterFinding.status === FINDING_STATUSES.PASS) {
      entries.push({
        finding: baselineFinding,
        outcome: VERIFICATION_OUTCOMES.VERIFIED_FIXED,
        afterStatus: afterFinding.status,
      });
      continue;
    }

    if (afterFinding.status === FINDING_STATUSES.FAIL) {
      const isRegression = baselineFinding.status !== FINDING_STATUSES.FAIL;

      entries.push({
        finding: baselineFinding,
        outcome: isRegression
          ? VERIFICATION_OUTCOMES.REGRESSED
          : VERIFICATION_OUTCOMES.STILL_FAILING,
        afterStatus: afterFinding.status,
      });
      continue;
    }

    entries.push({
      finding: baselineFinding,
      outcome: VERIFICATION_OUTCOMES.UNKNOWN,
      afterStatus: afterFinding.status,
      reason: UNKNOWN_REASONS.MANUAL,
    });
  }

  const counts: Record<VerificationOutcome, number> = {
    [VERIFICATION_OUTCOMES.VERIFIED_FIXED]: 0,
    [VERIFICATION_OUTCOMES.STILL_FAILING]: 0,
    [VERIFICATION_OUTCOMES.REGRESSED]: 0,
    [VERIFICATION_OUTCOMES.UNKNOWN]: 0,
  };

  for (const entry of entries) {
    counts[entry.outcome] += 1;
  }

  const targetUidsResolved = new Set(resolvedTargets);
  const newFailures = after.filter(
    (finding) =>
      finding.status === FINDING_STATUSES.FAIL &&
      !targetUidsResolved.has(finding.uid),
  );

  return { entries, counts, newFailures };
}

/** Placeholder for a requested target uid that is missing from the baseline. */
function emptyFinding(): VerifyFinding {
  return {
    id: "",
    uid: "",
    status: FINDING_STATUSES.FAIL,
    severity: FINDING_SEVERITIES.INFORMATIONAL,
    check_id: "",
    status_extended: "",
    delta: null,
    muted: null,
  };
}
