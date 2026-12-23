import { describe, expect, it, vi } from "vitest";

vi.mock("server-only", () => ({}));

import { verifyFindings } from "@/lib/lighthouse-v1/tools/verify-findings";
import { FINDING_STATUSES } from "@/lib/lighthouse-v1/verification";
import type {
  VerificationResult,
  VerifyFinding,
} from "@/lib/lighthouse-v1/verification";

const finding = (
  uid: string,
  status: VerifyFinding["status"],
): VerifyFinding => ({
  id: `id-${uid}`,
  uid,
  status,
  severity: "critical",
  check_id: "s3_bucket_public_access",
  status_extended: "The bucket is public",
  delta: null,
  muted: false,
});

describe("verify_findings tool", () => {
  it("is registered under the verify_findings name", () => {
    expect(verifyFindings.name).toBe("verify_findings");
  });

  it("classifies baseline and post-scan findings through the comparison core", async () => {
    const result = (await verifyFindings.invoke({
      before: [finding("bucket-a", FINDING_STATUSES.FAIL)],
      after: [finding("bucket-a", FINDING_STATUSES.PASS)],
    })) as VerificationResult;

    expect(result.counts).toEqual({
      verified_fixed: 1,
      still_failing: 0,
      regressed: 0,
      unknown: 0,
    });
    expect(result.entries[0].outcome).toBe("verified_fixed");
  });

  it("accepts rows that omit the metadata the MCP serializer drops", async () => {
    const sparse = {
      id: "id-bucket-a",
      uid: "bucket-a",
      status: FINDING_STATUSES.PASS,
      severity: "critical",
      check_id: "s3_bucket_public_access",
    } as unknown as VerifyFinding;

    const result = (await verifyFindings.invoke({
      before: [{ ...sparse, status: FINDING_STATUSES.FAIL }],
      after: [sparse],
    })) as VerificationResult;

    expect(result.counts.verified_fixed).toBe(1);
    expect(result.entries[0].finding.status_extended).toBe("");
    expect(result.entries[0].finding.delta).toBeNull();
    expect(result.entries[0].finding.muted).toBeNull();
  });
});
