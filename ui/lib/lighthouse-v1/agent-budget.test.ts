import { describe, expect, it } from "vitest";

import {
  AgentLoopBudgetError,
  createLoopBudgetTracker,
  trackLoopBudget,
} from "./agent-budget";

const modelStart = { event: "on_chat_model_start", tags: ["lighthouse-agent"] };
const modelEnd = { event: "on_chat_model_end", tags: ["lighthouse-agent"] };
const modelDelta = (content: string) => ({
  event: "on_chat_model_stream",
  tags: ["lighthouse-agent"],
  data: { chunk: { content } },
});
const toolStart = { event: "on_tool_start", tags: ["lighthouse-agent"] };

describe("createLoopBudgetTracker", () => {
  it("should abort once the iteration cap is exceeded", () => {
    const tracker = createLoopBudgetTracker(2, 1000);

    tracker.observe(modelEnd);
    tracker.observe(modelEnd);

    expect(() => tracker.observe(modelEnd)).toThrow(AgentLoopBudgetError);
    expect(tracker.stats.iterations).toBe(3);
  });

  it("should refuse to start a model call once the iteration cap is spent", () => {
    const tracker = createLoopBudgetTracker(1, 1000);

    tracker.observe(modelStart);
    tracker.observe(modelEnd);

    expect(() => tracker.observe(modelStart)).toThrow(AgentLoopBudgetError);
    expect(tracker.stats.iterations).toBe(1);
  });

  it("should count only lighthouse-agent model rounds as iterations", () => {
    const tracker = createLoopBudgetTracker(1, 1000);

    tracker.observe({ ...modelEnd, tags: ["other-tag"] });
    tracker.observe(toolStart);

    expect(tracker.stats.iterations).toBe(0);
    expect(() => tracker.observe(modelEnd)).not.toThrow();
  });

  it("should abort once the approximate token budget is exceeded", () => {
    const tracker = createLoopBudgetTracker(10, 10);

    // 40 characters ≈ 10 tokens: at the cap but not beyond it.
    tracker.observe(modelDelta("x".repeat(40)));

    expect(tracker.stats.approximateTokens).toBe(10);
    expect(() => tracker.observe(modelDelta("x"))).toThrow(
      AgentLoopBudgetError,
    );
  });

  it("should count streamed characters in content blocks and tool_call_chunks", () => {
    const tracker = createLoopBudgetTracker(10, 10);
    const blocksDelta = {
      event: "on_chat_model_stream",
      tags: ["lighthouse-agent"],
      data: {
        chunk: {
          content: [
            { type: "text", text: "x".repeat(20) },
            { type: "reasoning", reasoning: "y".repeat(20) },
          ],
        },
      },
    };
    const toolArgsDelta = {
      event: "on_chat_model_stream",
      tags: ["lighthouse-agent"],
      data: {
        chunk: {
          content: "",
          tool_call_chunks: [{ name: "tool", args: "z" }],
        },
      },
    };

    tracker.observe(blocksDelta);

    // 40 characters in blocks ≈ 10 tokens: at the cap, not beyond it.
    expect(tracker.stats.approximateTokens).toBe(10);
    expect(() => tracker.observe(toolArgsDelta)).toThrow(AgentLoopBudgetError);
  });

  it("should use a clean user-facing message on abort", () => {
    const tracker = createLoopBudgetTracker(0, 10);

    try {
      tracker.observe(modelEnd);
    } catch (error) {
      expect(error).toBeInstanceOf(AgentLoopBudgetError);
      expect((error as Error).message).toContain(
        "maximum number of reasoning steps",
      );
      expect((error as Error).message).not.toMatch(/recursion|langgraph/i);
    }

    expect.assertions(3);
  });
});

describe("trackLoopBudget", () => {
  it("should pass events through until a cap is hit, then abort", async () => {
    const events = [modelEnd, modelEnd, modelEnd];
    const yielded: unknown[] = [];

    const collect = async () => {
      for await (const event of trackLoopBudget(
        events,
        createLoopBudgetTracker(2, 1000),
      )) {
        yielded.push(event);
      }
    };

    await expect(collect()).rejects.toThrow(AgentLoopBudgetError);
    expect(yielded).toHaveLength(2);
  });
});
