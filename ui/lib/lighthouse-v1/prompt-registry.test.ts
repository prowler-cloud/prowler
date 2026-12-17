import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  PROMPT_IDS,
  compilePrompt,
  getPrompt,
  getPromptVersions,
} from "./prompt-registry";

const sha256 = (value: string): string =>
  createHash("sha256").update(value, "utf8").digest("hex");

// Pinned so a prompt version can never silently change: editing a template
// must mean registering a new version.
const V1_TEMPLATE_SHA256 =
  "0b12ae77ce26ae47bbdae8587b1c21757b34a030c6b59da8fd48e7fe426a0968";
const V2_TEMPLATE_SHA256 =
  "b6730fa53d5ddf44081c5231789e30ec56fc0bb32481d2a74a8ee0d53442ff98";
const V3_TEMPLATE_SHA256 =
  "fd280320496a48bdd4f6bc57e91a5503704e9da7ac8a8744d0b100ecbd5e8aae";

describe("prompt registry", () => {
  it("keeps the registered version set immutable", () => {
    expect(getPromptVersions(PROMPT_IDS.SYSTEM)).toEqual([1, 2, 3]);
    expect(Object.isFrozen(getPrompt(PROMPT_IDS.SYSTEM, 1))).toBe(true);
    expect(Object.isFrozen(getPrompt(PROMPT_IDS.SYSTEM, 2))).toBe(true);
    expect(Object.isFrozen(getPrompt(PROMPT_IDS.SYSTEM, 3))).toBe(true);
  });

  it("serves the v1 template byte-for-byte", () => {
    const record = getPrompt(PROMPT_IDS.SYSTEM, 1);

    expect(record).toBeDefined();
    expect(sha256(record!.template)).toBe(V1_TEMPLATE_SHA256);
  });

  it("pins the active v2 template", () => {
    const record = getPrompt(PROMPT_IDS.SYSTEM, 2);

    expect(record).toBeDefined();
    expect(sha256(record!.template)).toBe(V2_TEMPLATE_SHA256);
  });

  it("pins the active v3 template", () => {
    const record = getPrompt(PROMPT_IDS.SYSTEM, 3);

    expect(record).toBeDefined();
    expect(sha256(record!.template)).toBe(V3_TEMPLATE_SHA256);
  });

  it("returns the latest version when none is requested", () => {
    expect(getPrompt(PROMPT_IDS.SYSTEM)?.version).toBe(3);
  });

  it("returns undefined for unknown versions", () => {
    expect(getPrompt(PROMPT_IDS.SYSTEM, 99)).toBeUndefined();
  });

  it("requires the findings-array, status and pagination contract in v3 only", () => {
    const v2 = getPrompt(PROMPT_IDS.SYSTEM, 2);
    const v3 = getPrompt(PROMPT_IDS.SYSTEM, 3);

    expect(v3?.template).toContain("extract the findings array");
    expect(v3?.template).toContain("status: []");
    expect(v3?.template).toContain("total_num_pages");
    expect(v3?.template).toContain("latest completed scan for its provider");
    expect(v2?.template).not.toContain("extract the findings array");
    expect(v2?.template).not.toContain("status: []");
  });

  it("keeps v1 free of the verify-then-report loop added in v2", () => {
    const v1 = getPrompt(PROMPT_IDS.SYSTEM, 1);
    const v2 = getPrompt(PROMPT_IDS.SYSTEM, 2);

    expect(v1?.template).not.toContain("verify_findings");
    expect(v1?.template).toContain("THREE meta-tools");
    expect(v2?.template).toContain("FOUR meta-tools");
    expect(v2?.template).toContain("verify_findings");
    expect(v2?.template).toContain("## Verify-Then-Report Loop");
  });

  it("replaces only the requested placeholders when compiling", () => {
    const compiled = compilePrompt(
      "A {{TOOL_LISTING}} B {{SKILL_CATALOG}} C {{UNKNOWN_VAR}}",
      { TOOL_LISTING: "tools" },
    );

    expect(compiled).toBe("A tools B {{SKILL_CATALOG}} C {{UNKNOWN_VAR}}");
  });

  it("replaces every occurrence of a placeholder", () => {
    expect(compilePrompt("{{X}} and {{X}}", { X: "y" })).toBe("y and y");
  });
});
