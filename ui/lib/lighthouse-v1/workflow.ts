import { addBreadcrumb } from "@sentry/nextjs";
import { createAgent } from "langchain";

import {
  getProviderCredentials,
  getTenantConfig,
} from "@/actions/lighthouse-v1/lighthouse";
import {
  MAX_AGENT_ITERATIONS,
  createLoopBudgetTracker,
  trackLoopBudget,
} from "@/lib/lighthouse-v1/agent-budget";
import { isAllowedTool } from "@/lib/lighthouse-v1/allowed-tools";
import { TOOLS_UNAVAILABLE_MESSAGE } from "@/lib/lighthouse-v1/constants";
import type { ProviderType } from "@/lib/lighthouse-v1/llm-factory";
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

  // Trace the exact (prompt, model, parameters) triple behind this run so
  // behavior can always be attributed to a registered prompt version.
  const promptMeta = {
    promptId: systemPromptRecord.id,
    promptVersion: systemPromptRecord.version,
    promptChangelogNote: systemPromptRecord.changelogNote,
    model: modelId,
    modelParams,
  };

  addBreadcrumb({
    category: "lighthouse-workflow",
    message: "Lighthouse workflow initialized",
    level: "info",
    data: promptMeta,
  });

  // Fall back to the tenant default model when the chat picked another model
  // and that model fails to initialize.
  const fallbackModel =
    runtimeConfig?.model && runtimeConfig.model !== defaultModel
      ? defaultModel
      : undefined;

  // Initialize LLM
  const llm = await createLLMWithFallback({
    provider: providerType,
    model: modelId,
    credentials,
    baseUrl,
    streaming: true,
    tags: ["lighthouse-agent"],
    modelParams,
    fallbackModel,
  });

  const agent = createAgent({
    model: llm,
    tools: [describeTool, executeTool, loadSkill, verifyFindings],
    systemPrompt,
  });

  // The route consumes only streamEvents; wrap it so the loop is capped at
  // MAX_AGENT_ITERATIONS rounds and an approximate token budget, aborting
  // with a clean user-facing message. LangGraph's hard recursion stop sits
  // beyond the cap as a backstop so the budget error always wins.
  type StreamEventsFn = typeof agent.streamEvents;
  const streamEvents: StreamEventsFn = (async (
    input: Parameters<StreamEventsFn>[0],
    config: Parameters<StreamEventsFn>[1],
  ) =>
    trackLoopBudget(
      await agent.streamEvents(
        input as never,
        {
          ...config,
          recursionLimit: MAX_AGENT_ITERATIONS * 3,
        } as never,
      ),
      createLoopBudgetTracker(),
    )) as unknown as StreamEventsFn;

  return { streamEvents, metadata: { prompt: promptMeta } };
}
