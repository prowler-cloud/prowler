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

    const created = await createLLMWithFallback(baseConfig, retryOptions);

    expect(created.llm).toEqual({ id: "primary" });
    expect(created.provider).toBe("openai");
    expect(created.model).toBe("gpt-5.2");
    expect(chatOpenAIMock).toHaveBeenCalledTimes(3);
    // Backoff doubles per attempt and is capped at maxBackoffMs.
    expect(setTimeoutSpy.mock.calls.map(([, ms]) => ms)).toEqual([1, 2]);
  });

  it("should fall back with the full secondary configuration and report it effective", async () => {
    chatOpenAIMock.mockImplementation(function (args: {
      modelName: string;
      apiKey?: string;
      configuration?: { baseURL?: string };
    }) {
      if (args.modelName === "gpt-5.2") {
        throw new Error("model unavailable");
      }
      return { id: "fallback" };
    });

    const created = await createLLMWithFallback(
      {
        ...baseConfig,
        modelParams: { maxTokens: 10 },
        fallback: {
          provider: "openai_compatible",
          model: "gpt-4.1",
          credentials: { api_key: "sk-fallback" },
          baseUrl: "https://fallback.example.com",
          streaming: true,
          modelParams: { maxTokens: 20 },
        },
      },
      retryOptions,
    );

    expect(created.llm).toEqual({ id: "fallback" });
    expect(created.provider).toBe("openai_compatible");
    expect(created.model).toBe("gpt-4.1");
    expect(created.modelParams).toEqual({ maxTokens: 20 });
    // 3 primary attempts, then 1 secondary attempt with its own config.
    expect(chatOpenAIMock).toHaveBeenCalledTimes(4);
    expect(chatOpenAIMock).toHaveBeenLastCalledWith(
      expect.objectContaining({
        modelName: "gpt-4.1",
        apiKey: "sk-fallback",
        configuration: { baseURL: "https://fallback.example.com" },
        maxTokens: 20,
      }),
    );
  });

  it("should throw the typed unavailable error when every attempt fails", async () => {
    const providerError = new Error("api key missing");
    chatOpenAIMock.mockImplementation(function () {
      throw providerError;
    });

    const failure = createLLMWithFallback(
      {
        ...baseConfig,
        fallback: {
          provider: "openai",
          model: "gpt-4.1",
          credentials: { api_key: "sk-test" },
        },
      },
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

    const created = await createLLMWithFallback(
      {
        ...baseConfig,
        fallback: {
          provider: baseConfig.provider,
          model: baseConfig.model,
          credentials: baseConfig.credentials,
        },
      },
      retryOptions,
    );

    expect(created.llm).toEqual({ id: "primary" });
    expect(chatOpenAIMock).toHaveBeenCalledTimes(2);
  });
});
