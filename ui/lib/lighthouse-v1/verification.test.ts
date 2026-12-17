import { describe, expect, it } from "vitest";

import {
  FINDING_STATUSES,
  UNKNOWN_REASONS,
  VERIFICATION_OUTCOMES,
  compareFindings,
  type VerifyFinding,
} from "./verification";

const finding = (
  uid: string,
  status: VerifyFinding["status"],
  overrides: Partial<VerifyFinding> = {},
): VerifyFinding => ({
  id: `id-${uid}`,
  uid,
  status,
  severity: "high",
  check_id: "s3_bucket_public_access",
  status_extended: "The bucket is public",
  delta: null,
  muted: false,
  ...overrides,
});

describe("compareFindings", () => {
  it("classifies a baseline FAIL finding as verified_fixed when it is PASS after the scan", () => {
    const result = compareFindings(
      [finding("bucket-a", FINDING_STATUSES.FAIL)],
      [finding("bucket-a", FINDING_STATUSES.PASS)],
    );

    expect(result.entries).toHaveLength(1);
    expect(result.entries[0].outcome).toBe(
      VERIFICATION_OUTCOMES.VERIFIED_FIXED,
    );
    expect(result.entries[0].afterStatus).toBe(FINDING_STATUSES.PASS);
    expect(result.counts).toEqual({
      verified_fixed: 1,
      still_failing: 0,
      regressed: 0,
      unknown: 0,
    });
  });

  it("classifies a FAIL finding that is still FAIL as still_failing", () => {
    const result = compareFindings(
      [finding("bucket-a", FINDING_STATUSES.FAIL)],
      [finding("bucket-a", FINDING_STATUSES.FAIL)],
    );

    expect(result.entries[0].outcome).toBe(VERIFICATION_OUTCOMES.STILL_FAILING);
    expect(result.counts.still_failing).toBe(1);
  });

  it("classifies a PASS baseline that turned FAIL as regressed", () => {
    const result = compareFindings(
      [finding("bucket-b", FINDING_STATUSES.PASS)],
      [finding("bucket-b", FINDING_STATUSES.FAIL)],
      ["bucket-b"],
    );

    expect(result.entries[0].outcome).toBe(VERIFICATION_OUTCOMES.REGRESSED);
    expect(result.counts.regressed).toBe(1);
  });

  it("classifies a target missing from the post-scan list as unknown", () => {
    const result = compareFindings(
      [finding("bucket-deleted", FINDING_STATUSES.FAIL)],
      [],
    );

    expect(result.entries[0].outcome).toBe(VERIFICATION_OUTCOMES.UNKNOWN);
    expect(result.entries[0].reason).toBe(UNKNOWN_REASONS.NOT_IN_POST_SCAN);
    expect(result.entries[0].afterStatus).toBeUndefined();
    expect(result.counts.unknown).toBe(1);
  });

  it("classifies an explicitly requested target missing from the baseline as unknown", () => {
    const result = compareFindings(
      [],
      [finding("bucket-x", FINDING_STATUSES.FAIL)],
      ["bucket-x"],
    );

    expect(result.entries[0].outcome).toBe(VERIFICATION_OUTCOMES.UNKNOWN);
    expect(result.entries[0].reason).toBe(UNKNOWN_REASONS.NOT_IN_BASELINE);
  });

  it("classifies a MANUAL post-scan status as unknown", () => {
    const result = compareFindings(
      [finding("bucket-c", FINDING_STATUSES.FAIL)],
      [finding("bucket-c", FINDING_STATUSES.MANUAL)],
    );

    expect(result.entries[0].outcome).toBe(VERIFICATION_OUTCOMES.UNKNOWN);
    expect(result.entries[0].reason).toBe(UNKNOWN_REASONS.MANUAL);
  });

  it("verifies only the requested targets when uids are given", () => {
    const result = compareFindings(
      [
        finding("bucket-a", FINDING_STATUSES.FAIL),
        finding("bucket-b", FINDING_STATUSES.FAIL),
      ],
      [
        finding("bucket-a", FINDING_STATUSES.PASS),
        finding("bucket-b", FINDING_STATUSES.FAIL),
      ],
      ["bucket-b"],
    );

    expect(result.entries).toHaveLength(1);
    expect(result.entries[0].finding.uid).toBe("bucket-b");
    expect(result.entries[0].outcome).toBe(VERIFICATION_OUTCOMES.STILL_FAILING);
  });

  it("collects post-scan FAIL findings outside the verified set as newFailures", () => {
    const result = compareFindings(
      [
        finding("bucket-a", FINDING_STATUSES.FAIL),
        finding("bucket-b", FINDING_STATUSES.PASS),
      ],
      [
        finding("bucket-a", FINDING_STATUSES.PASS),
        finding("bucket-b", FINDING_STATUSES.FAIL),
        finding("bucket-new", FINDING_STATUSES.FAIL),
      ],
    );

    // Only the baseline FAIL finding (bucket-a) is verified by default;
    // bucket-b regressed and bucket-new appeared outside the verified set.
    expect(result.entries.map((entry) => entry.outcome)).toEqual([
      VERIFICATION_OUTCOMES.VERIFIED_FIXED,
    ]);
    expect(result.newFailures.map((finding) => finding.uid)).toEqual([
      "bucket-b",
      "bucket-new",
    ]);
  });

  it("keeps the first occurrence when a scan returns duplicate uids", () => {
    const result = compareFindings(
      [finding("bucket-a", FINDING_STATUSES.FAIL)],
      [
        finding("bucket-a", FINDING_STATUSES.PASS),
        finding("bucket-a", FINDING_STATUSES.FAIL, { id: "duplicate" }),
      ],
    );

    expect(result.entries[0].outcome).toBe(
      VERIFICATION_OUTCOMES.VERIFIED_FIXED,
    );
    expect(result.newFailures).toEqual([]);
  });

  it("does not default-target a uid whose deduplicated baseline row is PASS", () => {
    const result = compareFindings(
      [
        finding("bucket-a", FINDING_STATUSES.PASS),
        finding("bucket-a", FINDING_STATUSES.FAIL, { id: "duplicate" }),
      ],
      [finding("bucket-a", FINDING_STATUSES.FAIL)],
    );

    expect(result.entries).toEqual([]);
    expect(result.newFailures.map((item) => item.uid)).toEqual(["bucket-a"]);
  });

  it("follows the first post-scan occurrence for newFailures and dedupes them", () => {
    const result = compareFindings(
      [],
      [
        finding("bucket-b", FINDING_STATUSES.PASS),
        finding("bucket-b", FINDING_STATUSES.FAIL, { id: "duplicate" }),
        finding("bucket-c", FINDING_STATUSES.FAIL),
        finding("bucket-c", FINDING_STATUSES.FAIL, { id: "duplicate-2" }),
      ],
    );

    expect(result.newFailures.map((item) => item.uid)).toEqual(["bucket-c"]);
  });

  it("returns empty results for empty inputs", () => {
    const result = compareFindings([], []);

    expect(result.entries).toEqual([]);
    expect(result.counts).toEqual({
      verified_fixed: 0,
      still_failing: 0,
      regressed: 0,
      unknown: 0,
    });
    expect(result.newFailures).toEqual([]);
  });
});
