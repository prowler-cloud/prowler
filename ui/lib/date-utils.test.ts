import { format, parseISO } from "date-fns";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getFailingForLabel, toLocalDateString } from "./date-utils";

describe("toLocalDateString", () => {
  it("returns undefined for nullish or empty input", () => {
    expect(toLocalDateString(undefined)).toBeUndefined();
    expect(toLocalDateString(null)).toBeUndefined();
    expect(toLocalDateString("")).toBeUndefined();
  });

  it("returns undefined for malformed strings", () => {
    expect(toLocalDateString("not-a-date")).toBeUndefined();
  });

  it("returns undefined for invalid Date instances", () => {
    expect(toLocalDateString(new Date("not-a-date"))).toBeUndefined();
  });

  it("formats an ISO string in the user's local timezone", () => {
    // Near UTC midnight — the UTC split ("2026-04-19") differs from the local
    // date for any tz with a positive offset. We pin parity with date-fns so
    // the assertion holds regardless of where CI runs.
    const iso = "2026-04-19T23:15:00Z";
    const expected = format(parseISO(iso), "yyyy-MM-dd");

    expect(toLocalDateString(iso)).toBe(expected);
  });

  it("formats a Date instance using its local calendar day", () => {
    const date = new Date(2026, 3, 20, 10, 0, 0); // April 20, 2026 local
    expect(toLocalDateString(date)).toBe("2026-04-20");
  });
});

describe("getFailingForLabel", () => {
  const DAY_MS = 24 * 60 * 60 * 1000;
  const NOW = new Date("2026-06-15T12:00:00Z");

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([
    [0, "< 1 day"],
    [1, "1 day"],
    [29, "29 days"],
    [30, "1 month"],
    [359, "11 months"],
    [360, "12 months"],
    [364, "12 months"],
    [365, "1 year"],
    [729, "1 year"],
    [730, "2 years"],
  ])("labels a finding failing for %i days as %s", (days, label) => {
    const firstSeenAt = new Date(NOW.getTime() - days * DAY_MS).toISOString();

    expect(getFailingForLabel(firstSeenAt)).toBe(label);
  });

  it("returns null for missing, malformed or future dates", () => {
    expect(getFailingForLabel(null)).toBeNull();
    expect(getFailingForLabel("not-a-date")).toBeNull();
    expect(
      getFailingForLabel(new Date(NOW.getTime() + DAY_MS).toISOString()),
    ).toBeNull();
  });
});
