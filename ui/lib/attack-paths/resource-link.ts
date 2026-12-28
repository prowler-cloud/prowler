import type { GraphNode } from "@/types/attack-paths";

const isFindingLabel = (label: string): boolean =>
  label
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "")
    .endsWith("finding");

/**
 * Builds a Resources page link that searches for the resource behind a graph node.
 * Returns null for finding nodes and for nodes without a usable identifier.
 */
export const getResourceSearchHref = (node: GraphNode): string | null => {
  if (node.labels.some(isFindingLabel)) {
    return null;
  }

  // Search (not an exact uid filter): graph ids don't always equal Prowler uids.
  const identifier = [node.properties.arn, node.properties.id]
    .map((value) => (typeof value === "string" ? value.trim() : ""))
    .find(Boolean);

  if (!identifier) {
    return null;
  }

  return `/resources?${new URLSearchParams({ "filter[search]": identifier })}`;
};
