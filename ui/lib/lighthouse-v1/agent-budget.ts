import { LIGHTHOUSE_AGENT_TAG } from "@/lib/lighthouse-v1/constants";

/**
 * Budgets for the Lighthouse agent loop: every iteration is a full model
 * inference, so the number of reasoning rounds and the approximate token
 * spend are both capped before the loop is aborted with a user-facing error.
 */
export const MAX_AGENT_ITERATIONS = 50;

/** Approximate tokens (~4 characters each) a single run may stream. */
const MAX_AGENT_TOKEN_BUDGET = 200_000;

const CHARS_PER_TOKEN = 4;

const ITERATION_BUDGET_MESSAGE =
  "The agent stopped after reaching the maximum number of reasoning steps for this run. Send a new message to continue.";

const TOKEN_BUDGET_MESSAGE =
  "The agent stopped because this run exceeded its maximum response budget. Send a new message to continue.";

/** Shape of the streamEvents v2 events the budget tracks. */
interface AgentStreamEvent {
  event: string;
  tags?: string[];
  data?: {
    chunk?: {
      content?: unknown;
      tool_call_chunks?: unknown;
    };
  };
}

interface LoopBudgetStats {
  iterations: number;
  approximateTokens: number;
}

export class AgentLoopBudgetError extends Error {
  readonly stats: LoopBudgetStats;

  constructor(message: string, stats: LoopBudgetStats) {
    super(message);
    this.name = "AgentLoopBudgetError";
    this.stats = stats;
  }
}

interface LoopBudgetTracker {
  readonly stats: LoopBudgetStats;
  /** Throws AgentLoopBudgetError once a cap is exceeded. */
  observe: (event: AgentStreamEvent) => void;
}

const isAgentModelEvent = (event: AgentStreamEvent): boolean =>
  Array.isArray(event.tags) && event.tags.includes(LIGHTHOUSE_AGENT_TAG);

const CONTENT_TEXT_KEYS = ["text", "reasoning", "thinking"] as const;

const countContentBlockCharacters = (block: unknown): number => {
  if (typeof block === "string") {
    return block.length;
  }
  if (!block || typeof block !== "object") {
    return 0;
  }
  const record = block as Record<string, unknown>;
  return CONTENT_TEXT_KEYS.reduce((total, key) => {
    const value = record[key];
    return total + (typeof value === "string" ? value.length : 0);
  }, 0);
};

const countStreamedCharacters = (event: AgentStreamEvent): number => {
  const chunk = event.data?.chunk;
  const content = chunk?.content;
  let characters = 0;

  if (typeof content === "string") {
    characters += content.length;
  } else if (Array.isArray(content)) {
    for (const block of content) {
      characters += countContentBlockCharacters(block);
    }
  }

  if (Array.isArray(chunk?.tool_call_chunks)) {
    for (const toolCallChunk of chunk.tool_call_chunks) {
      if (toolCallChunk && typeof toolCallChunk === "object") {
        const args = (toolCallChunk as Record<string, unknown>).args;
        if (typeof args === "string") {
          characters += args.length;
        }
      }
    }
  }

  return characters;
};

export function createLoopBudgetTracker(
  maxIterations: number = MAX_AGENT_ITERATIONS,
  maxTokens: number = MAX_AGENT_TOKEN_BUDGET,
): LoopBudgetTracker {
  const stats: LoopBudgetStats = { iterations: 0, approximateTokens: 0 };

  return {
    stats,
    observe(event) {
      if (!isAgentModelEvent(event)) {
        return;
      }

      if (event.event === "on_chat_model_start") {
        if (stats.iterations >= maxIterations) {
          throw new AgentLoopBudgetError(ITERATION_BUDGET_MESSAGE, stats);
        }
      }

      if (event.event === "on_chat_model_end") {
        stats.iterations += 1;
        if (stats.iterations > maxIterations) {
          throw new AgentLoopBudgetError(ITERATION_BUDGET_MESSAGE, stats);
        }
      }

      if (event.event === "on_chat_model_stream") {
        stats.approximateTokens +=
          countStreamedCharacters(event) / CHARS_PER_TOKEN;
        if (stats.approximateTokens > maxTokens) {
          throw new AgentLoopBudgetError(TOKEN_BUDGET_MESSAGE, stats);
        }
      }
    },
  };
}

/** Ends the wrapped stream with a budget error once a cap is hit. */
export function trackLoopBudget<Event>(
  events: AsyncIterable<Event> | Iterable<Event>,
  tracker: LoopBudgetTracker,
): AsyncGenerator<Event> {
  async function* budgeted(): AsyncGenerator<Event> {
    for await (const event of events) {
      tracker.observe(event as AgentStreamEvent);
      yield event;
    }
  }

  return budgeted();
}
