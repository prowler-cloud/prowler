import { describe, expect, it } from "vitest";

import type { GraphNode } from "@/types/attack-paths";

import { getResourceSearchHref } from "./resource-link";

const buildNode = (
  labels: string[],
  properties: GraphNode["properties"],
): GraphNode => ({ id: "graph-node-id", labels, properties });

describe("getResourceSearchHref", () => {
  it("prefers the ARN to search the resource", () => {
    // Given
    const node = buildNode(["AWSRole"], {
      id: "AROAEXAMPLE",
      arn: "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_1a2b",
    });

    // When
    const href = getResourceSearchHref(node);

    // Then
    expect(href).toBe(
      "/resources?filter%5Bsearch%5D=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Faws-reserved%2Fsso.amazonaws.com%2FAWSReservedSSO_Admin_1a2b",
    );
  });

  it("falls back to the node id property", () => {
    const node = buildNode(["S3Bucket"], { id: "my-bucket" });

    expect(getResourceSearchHref(node)).toBe(
      "/resources?filter%5Bsearch%5D=my-bucket",
    );
  });

  it.each([
    ["Prowler findings", ["ProwlerFinding"], { id: "finding-123" }],
    ["cloud-provider findings", ["GuardDutyFinding"], { id: "gd-123" }],
    ["nodes without an identifier", ["S3Bucket"], { name: "bucket" }],
    ["nodes with a blank identifier", ["S3Bucket"], { arn: "  ", id: "" }],
  ])("returns null for %s", (_, labels, properties) => {
    expect(getResourceSearchHref(buildNode(labels, properties))).toBeNull();
  });
});
