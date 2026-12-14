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

const countStreamedCharacters = (event: AgentStreamEvent): number => {
  const content = event.data?.chunk?.content;
  return typeof content === "string" ? content.length : 0;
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
