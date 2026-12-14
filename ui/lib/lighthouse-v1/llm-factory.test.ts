import { afterEach, describe, expect, it, vi } from "vitest";

import {
  LLMProviderUnavailableError,
  createLLMWithFallback,
  type LLMConfig,
} from "./llm-factory";

const { chatOpenAIMock } = vi.hoisted(() => ({ chatOpenAIMock: vi.fn() }));

// The factory invokes the provider classes with `new`, so every mock
// implementation must be a constructible function.
vi.mock("@langchain/openai", () => ({ ChatOpenAI: chatOpenAIMock }));
vi.mock("@langchain/aws", () => ({
  BedrockRuntimeClient: vi.fn(),
  ChatBedrockConverse: vi.fn(),
}));

const baseConfig: LLMConfig = {
  provider: "openai",
  model: "gpt-5.2",
  credentials: { api_key: "sk-test" },
};

const retryOptions = { maxAttempts: 3, initialBackoffMs: 1, maxBackoffMs: 2 };

afterEach(() => {
  chatOpenAIMock.mockReset();
  vi.restoreAllMocks();
});

describe("createLLMWithFallback", () => {
  it("should retry the primary model with capped exponential backoff", async () => {
    chatOpenAIMock
      .mockImplementationOnce(function () {
        throw new Error("transient");
      })
      .mockImplementationOnce(function () {
        throw new Error("transient");
      })
      .mockImplementationOnce(function () {
        return { id: "primary" };
      });
    const setTimeoutSpy = vi.spyOn(globalThis, "setTimeout");

    const llm = await createLLMWithFallback(baseConfig, retryOptions);

    expect(llm).toEqual({ id: "primary" });
    expect(chatOpenAIMock).toHaveBeenCalledTimes(3);
    // Backoff doubles per attempt and is capped at maxBackoffMs.
    expect(setTimeoutSpy.mock.calls.map(([, ms]) => ms)).toEqual([1, 2]);
  });

  it("should fall back to the configured secondary model", async () => {
    chatOpenAIMock.mockImplementation(function (args: { modelName: string }) {
      if (args.modelName === "gpt-5.2") {
        throw new Error("model unavailable");
      }
      return { id: "fallback" };
    });

    const llm = await createLLMWithFallback(
      { ...baseConfig, fallbackModel: "gpt-4.1" },
      retryOptions,
    );

    expect(llm).toEqual({ id: "fallback" });
    // 3 primary attempts, then 1 secondary attempt.
    expect(chatOpenAIMock).toHaveBeenCalledTimes(4);
    expect(chatOpenAIMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ modelName: "gpt-4.1" }),
    );
  });

  it("should throw the typed unavailable error when every attempt fails", async () => {
    const providerError = new Error("api key missing");
    chatOpenAIMock.mockImplementation(function () {
      throw providerError;
    });

    const failure = createLLMWithFallback(
      { ...baseConfig, fallbackModel: "gpt-4.1" },
      retryOptions,
    );

    await expect(failure).rejects.toThrow(LLMProviderUnavailableError);
    await expect(failure).rejects.toThrow(/currently unavailable/i);
    // 3 primary attempts + 3 secondary attempts, then the typed error.
    expect(chatOpenAIMock).toHaveBeenCalledTimes(6);
  });

  it("should skip the fallback when the secondary equals the primary", async () => {
    chatOpenAIMock
      .mockImplementationOnce(function () {
        throw new Error("transient");
      })
      .mockImplementationOnce(function () {
        return { id: "primary" };
      });

    const llm = await createLLMWithFallback(
      { ...baseConfig, fallbackModel: baseConfig.model },
      retryOptions,
    );

    expect(llm).toEqual({ id: "primary" });
    expect(chatOpenAIMock).toHaveBeenCalledTimes(2);
  });
});
