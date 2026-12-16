import type { BaseChatModel } from "@langchain/core/language_models/chat_models";
import type { StreamEvent } from "@langchain/core/tracers/log_stream";
import { addBreadcrumb } from "@sentry/nextjs";
import { createAgent } from "langchain";

import {
  getProviderCredentials,
  getTenantConfig,
} from "@/actions/lighthouse-v1/lighthouse";
import {
  AgentLoopBudgetError,
  MAX_AGENT_ITERATIONS,
  createLoopBudgetTracker,
  trackLoopBudget,
} from "@/lib/lighthouse-v1/agent-budget";
import { isAllowedTool } from "@/lib/lighthouse-v1/allowed-tools";
import { TOOLS_UNAVAILABLE_MESSAGE } from "@/lib/lighthouse-v1/constants";
import type { LLMConfig, ProviderType } from "@/lib/lighthouse-v1/llm-factory";
import { createLLMWithFallback } from "@/lib/lighthouse-v1/llm-factory";
import {
  getMCPTools,
  initializeMCPClient,
  isMCPAvailable,
} from "@/lib/lighthouse-v1/mcp-client";
import { compilePrompt } from "@/lib/lighthouse-v1/prompt-registry";
import { getAllSkillMetadata } from "@/lib/lighthouse-v1/skills/index";
import {
  generateSkillCatalog,
  generateUserDataSection,
  LIGHTHOUSE_SYSTEM_PROMPT,
} from "@/lib/lighthouse-v1/system-prompt";
import { loadSkill } from "@/lib/lighthouse-v1/tools/load-skill";
import { describeTool, executeTool } from "@/lib/lighthouse-v1/tools/meta-tool";
import { verifyFindings } from "@/lib/lighthouse-v1/tools/verify-findings";
import { getModelParams } from "@/lib/lighthouse-v1/utils";

export interface RuntimeConfig {
  model?: string;
  provider?: string;
  businessContext?: string;
  currentData?: string;
}

/**
 * Truncate description to specified length
 */
function truncateDescription(desc: string | undefined, maxLen: number): string {
  if (!desc) return "No description available";

  const cleaned = desc.replace(/\n/g, " ").replace(/\s+/g, " ").trim();

  if (cleaned.length <= maxLen) return cleaned;

  return cleaned.substring(0, maxLen) + "...";
}

/**
 * Generate dynamic tool listing from MCP tools.
 * Only includes tools that are explicitly whitelisted.
 */
function generateToolListing(): string {
  if (!isMCPAvailable()) {
    return TOOLS_UNAVAILABLE_MESSAGE;
  }

  const mcpTools = getMCPTools();

  if (mcpTools.length === 0) {
    return TOOLS_UNAVAILABLE_MESSAGE;
  }

  // Only include whitelisted tools
  const safeTools = mcpTools.filter((tool) => isAllowedTool(tool.name));

  let listing = "\n## Available Prowler Tools\n\n";
  listing += `${safeTools.length} tools loaded from Prowler MCP\n\n`;

  for (const tool of safeTools) {
    const desc = truncateDescription(tool.description, 150);
    listing += `- **${tool.name}**: ${desc}\n`;
  }

  listing +=
    "\nUse describe_tool with exact tool name to see full schema and parameters.\n";

  return listing;
}

export async function initLighthouseWorkflow(runtimeConfig?: RuntimeConfig) {
  await initializeMCPClient();

  const toolListing = generateToolListing();

  const systemPromptRecord = LIGHTHOUSE_SYSTEM_PROMPT;

  let systemPrompt = compilePrompt(systemPromptRecord.template, {
    TOOL_LISTING: toolListing,
  });

  // Generate and inject skill catalog
  const skillCatalog = generateSkillCatalog(getAllSkillMetadata());
  systemPrompt = compilePrompt(systemPrompt, {
    SKILL_CATALOG: skillCatalog,
  });

  // Add user-provided data section if available
  const userDataSection = generateUserDataSection(
    runtimeConfig?.businessContext,
    runtimeConfig?.currentData,
  );

  if (userDataSection) {
    systemPrompt += userDataSection;
  }

  const tenantConfigResult = await getTenantConfig();
  const tenantConfig = tenantConfigResult?.data?.attributes;

  const defaultProvider = tenantConfig?.default_provider || "openai";
  const defaultModels = tenantConfig?.default_models || {};
  const defaultModel = defaultModels[defaultProvider] || "gpt-5.2";

  const providerType = (runtimeConfig?.provider ||
    defaultProvider) as ProviderType;
  const modelId = runtimeConfig?.model || defaultModel;

  // Get credentials
  const providerConfig = await getProviderCredentials(providerType);
  const { credentials, base_url: baseUrl } = providerConfig;

  // Get model params
  const modelParams = getModelParams({ model: modelId });

  // The fallback carries the full tenant-default configuration (provider,
  // credentials, base URL, model and params), not just the default model
  // name on the chat-selected provider's credentials.
  let fallbackConfig: LLMConfig["fallback"];
  if (providerType !== defaultProvider || modelId !== defaultModel) {
    const fallbackProviderConfig =
      await getProviderCredentials(defaultProvider);
    fallbackConfig = {
      provider: defaultProvider as ProviderType,
      model: defaultModel,
      credentials: fallbackProviderConfig.credentials,
      baseUrl: fallbackProviderConfig.base_url,
      streaming: true,
      tags: ["lighthouse-agent"],
      modelParams: getModelParams({ model: defaultModel }),
    };
  }

  // Initialize LLM, recording the effective (actually built) model.
  const created = await createLLMWithFallback({
    provider: providerType,
    model: modelId,
    credentials,
    baseUrl,
    streaming: true,
    tags: ["lighthouse-agent"],
    modelParams,
    fallback: fallbackConfig,
  });

  // Trace the exact (prompt, model, parameters) triple behind this run so
  // behavior can always be attributed to a registered prompt version. The
  // requested selection is kept separately for diagnosis.
  const promptMeta = {
    promptId: systemPromptRecord.id,
    promptVersion: systemPromptRecord.version,
    promptChangelogNote: systemPromptRecord.changelogNote,
    model: created.model,
    provider: created.provider,
    modelParams: created.modelParams,
    requestedModel: modelId,
    requestedProvider: providerType,
    requestedModelParams: modelParams,
  };

  addBreadcrumb({
    category: "lighthouse-workflow",
    message: "Lighthouse workflow initialized",
    level: "info",
    data: promptMeta,
  });

  const tools = [describeTool, executeTool, loadSkill, verifyFindings];
  const createWorkflowAgent = (model: BaseChatModel) =>
    createAgent({ model, tools, systemPrompt });
  const agent = createWorkflowAgent(created.llm);

  // The route consumes only streamEvents; wrap it so the loop is capped at
  // MAX_AGENT_ITERATIONS rounds and an approximate token budget, aborting
  // with a clean user-facing message. LangGraph's hard recursion stop sits
  // beyond the cap as a backstop so the budget error always wins.
  //
  // Execution fallback: model construction succeeding does not mean the
  // provider request will, so if the primary agent fails before emitting any
  // model chunk or tool event, retry once on the tenant-default agent. Once
  // output or a tool event has been emitted nothing is replayed.
  type StreamEventsFn = typeof agent.streamEvents;
  async function* streamEvents(
    input: Parameters<StreamEventsFn>[0],
    config: Parameters<StreamEventsFn>[1],
  ): AsyncGenerator<StreamEvent> {
    const tracker = createLoopBudgetTracker();
    const streamOptions = {
      ...config,
      version: "v2" as const,
      recursionLimit: MAX_AGENT_ITERATIONS * 3,
    };
    let emittedOutput = false;
    const noteEvent = (event: unknown) => {
      const name = (event as { event?: unknown })?.event;
      if (
        name === "on_chat_model_stream" ||
        name === "on_tool_start" ||
        name === "on_tool_end"
      ) {
        emittedOutput = true;
      }
    };

    try {
      for await (const event of trackLoopBudget(
        await agent.streamEvents(input, streamOptions),
        tracker,
      )) {
        noteEvent(event);
        yield event;
      }
    } catch (error) {
      const alreadyOnFallback =
        fallbackConfig !== undefined &&
        created.provider === fallbackConfig.provider &&
        created.model === fallbackConfig.model;
      if (
        emittedOutput ||
        !fallbackConfig ||
        alreadyOnFallback ||
        error instanceof AgentLoopBudgetError
      ) {
        throw error;
      }
      const fallbackCreated = await createLLMWithFallback(fallbackConfig);
      promptMeta.model = fallbackCreated.model;
      promptMeta.provider = fallbackCreated.provider;
      promptMeta.modelParams = fallbackCreated.modelParams;
      addBreadcrumb({
        category: "lighthouse-workflow",
        message: "Lighthouse workflow fell back to the tenant default model",
        level: "warning",
        data: promptMeta,
      });
      const fallbackAgent = createWorkflowAgent(fallbackCreated.llm);
      yield* trackLoopBudget(
        await fallbackAgent.streamEvents(input, streamOptions),
        tracker,
      );
    }
  }

  return { streamEvents, metadata: { prompt: promptMeta } };
}
