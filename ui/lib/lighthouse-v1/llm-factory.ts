import { BedrockRuntimeClient } from "@aws-sdk/client-bedrock-runtime";
import { ChatBedrockConverse } from "@langchain/aws";
import { BaseChatModel } from "@langchain/core/language_models/chat_models";
import { ChatOpenAI } from "@langchain/openai";

const PROVIDER_TYPES = {
  OPENAI: "openai",
  BEDROCK: "bedrock",
  OPENAI_COMPATIBLE: "openai_compatible",
} as const;

export type ProviderType = (typeof PROVIDER_TYPES)[keyof typeof PROVIDER_TYPES];

export interface LLMCredentials {
  api_key?: string;
  access_key_id?: string;
  secret_access_key?: string;
  region?: string;
}

export interface LLMConfig {
  provider: ProviderType;
  model: string;
  credentials: LLMCredentials;
  baseUrl?: string;
  streaming?: boolean;
  tags?: string[];
  modelParams?: {
    maxTokens?: number;
    temperature?: number;
    reasoningEffort?: string;
  };
  /** Secondary model used when the primary model fails to initialize. */
  fallbackModel?: string;
}

function createBedrockClient(
  credentials: LLMCredentials,
): BedrockRuntimeClient {
  if (!credentials.region) {
    throw new Error("Bedrock provider requires region");
  }

  if (credentials.api_key) {
    return new BedrockRuntimeClient({
      region: credentials.region,
      token: async () => ({ token: credentials.api_key as string }),
      authSchemePreference: ["httpBearerAuth"],
    });
  }

  if (!credentials.access_key_id || !credentials.secret_access_key) {
    throw new Error(
      "Bedrock provider requires either api_key or access_key_id and secret_access_key",
    );
  }

  return new BedrockRuntimeClient({
    region: credentials.region,
    credentials: {
      accessKeyId: credentials.access_key_id,
      secretAccessKey: credentials.secret_access_key,
    },
  });
}

function createBedrockLLM(config: LLMConfig): ChatBedrockConverse {
  const client = createBedrockClient(config.credentials);

  return new ChatBedrockConverse({
    model: config.model,
    client,
    region: config.credentials.region!,
    streaming: config.streaming,
    tags: config.tags,
    maxTokens: config.modelParams?.maxTokens,
    temperature: config.modelParams?.temperature,
  });
}

const FALLBACK_RETRY = {
  maxAttempts: 3,
  initialBackoffMs: 250,
  maxBackoffMs: 1_000,
} as const;

export interface LLMFallbackOptions {
  maxAttempts?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
}

/** Typed failure the chat UI can surface without leaking provider internals. */
export class LLMProviderUnavailableError extends Error {
  constructor(message: string, cause: unknown) {
    super(message, { cause });
    this.name = "LLMProviderUnavailableError";
  }
}

const delay = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

async function createLLMWithRetry(
  config: LLMConfig,
  options: {
    maxAttempts: number;
    initialBackoffMs: number;
    maxBackoffMs: number;
  },
): Promise<BaseChatModel> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return createLLM(config);
    } catch (error) {
      if (attempt >= options.maxAttempts) {
        throw error;
      }
      await delay(
        Math.min(
          options.initialBackoffMs * 2 ** (attempt - 1),
          options.maxBackoffMs,
        ),
      );
    }
  }
}

/**
 * Build the chat model through the fallback chain: retry the primary model
 * with capped exponential backoff, then the secondary model if one is
 * configured, and fail with a typed error the chat UI can surface.
 */
export async function createLLMWithFallback(
  config: LLMConfig,
  options?: LLMFallbackOptions,
): Promise<BaseChatModel> {
  const retry = { ...FALLBACK_RETRY, ...options };
  const fallbackModel =
    config.fallbackModel && config.fallbackModel !== config.model
      ? config.fallbackModel
      : undefined;

  let primaryError: unknown;
  try {
    return await createLLMWithRetry(config, retry);
  } catch (error) {
    primaryError = error;
  }

  if (fallbackModel) {
    try {
      return await createLLMWithRetry(
        { ...config, model: fallbackModel },
        retry,
      );
    } catch {
      // The secondary model failed too; report the provider as unavailable.
    }
  }

  throw new LLMProviderUnavailableError(
    "The AI provider is currently unavailable. Check the Lighthouse provider configuration and try again.",
    primaryError,
  );
}

function createLLM(config: LLMConfig): BaseChatModel {
  switch (config.provider) {
    case PROVIDER_TYPES.OPENAI:
      return new ChatOpenAI({
        modelName: config.model,
        apiKey: config.credentials.api_key,
        streaming: config.streaming,
        tags: config.tags,
        maxTokens: config.modelParams?.maxTokens,
        temperature: config.modelParams?.temperature,
      });

    case PROVIDER_TYPES.OPENAI_COMPATIBLE:
      return new ChatOpenAI({
        modelName: config.model,
        apiKey: config.credentials.api_key,
        configuration: {
          baseURL: config.baseUrl,
        },
        streaming: config.streaming,
        tags: config.tags,
        maxTokens: config.modelParams?.maxTokens,
        temperature: config.modelParams?.temperature,
      });

    case PROVIDER_TYPES.BEDROCK:
      return createBedrockLLM(config);

    default:
      throw new Error(`Unknown provider type: ${config.provider}`);
  }
}
