/**
 * Per-session ring buffer of the last SSE events, replayed to a reconnecting
 * client before the live stream. The upstream API publishes SSE with no
 * replay buffer, so without this a dropped connection loses the tail of the
 * run it missed.
 *
 * Each recorded event gets a per-session sequence id carried in its SSE
 * `id:` field. A browser EventSource echoes the last id it applied as
 * `Last-Event-ID` when it auto-reconnects, and only events after that
 * cursor are replayed, so a reconnect never re-applies a delta it already
 * showed. A fresh subscription sends no cursor and replays nothing, so a
 * previous run's terminal event can never leak into a new submission.
 */

const REPLAY_CAPACITY = 50;
const MAX_TRACKED_SESSIONS = 200;
const EVENT_DELIMITER = "\n\n";

interface BufferedEvent {
  seq: number;
  text: string;
}

interface SessionReplayBuffer {
  nextSeq: number;
  events: BufferedEvent[];
}

const replayBuffers = new Map<string, SessionReplayBuffer>();

function getOrCreateBuffer(sessionId: string): SessionReplayBuffer {
  let buffer = replayBuffers.get(sessionId);

  if (!buffer) {
    if (replayBuffers.size >= MAX_TRACKED_SESSIONS) {
      // Evict the oldest session so the per-process buffer stays bounded.
      const oldest = replayBuffers.keys().next();
      if (!oldest.done) {
        replayBuffers.delete(oldest.value);
      }
    }
    buffer = { nextSeq: 0, events: [] };
    replayBuffers.set(sessionId, buffer);
  }

  return buffer;
}

function eventTextWithId(event: string, seq: number): string {
  // Replace any upstream id: the proxy sequence is the client's cursor.
  const lines = event.split("\n").filter((line) => !line.startsWith("id:"));
  return [`id: ${seq}`, ...lines].join("\n");
}

export function recordEvent(sessionId: string, event: string): number {
  const buffer = getOrCreateBuffer(sessionId);
  buffer.nextSeq += 1;
  const seq = buffer.nextSeq;

  buffer.events.push({ seq, text: eventTextWithId(event.trim(), seq) });
  if (buffer.events.length > REPLAY_CAPACITY) {
    buffer.events.splice(0, buffer.events.length - REPLAY_CAPACITY);
  }

  return seq;
}

export function replayBufferedEvents(
  sessionId: string,
  afterSeq?: number,
): string {
  // No cursor means a fresh subscription, not a reconnect: replay nothing.
  if (afterSeq === undefined) {
    return "";
  }
  const buffer = replayBuffers.get(sessionId);
  if (!buffer?.events.length) {
    return "";
  }
  const events = buffer.events
    .filter((event) => event.seq > afterSeq)
    .map((event) => event.text);
  if (!events.length) {
    return "";
  }
  return `${events.join(EVENT_DELIMITER)}${EVENT_DELIMITER}`;
}

/**
 * Buffers complete SSE events so each can be recorded with its sequence id
 * and forwarded; a trailing partial event is forwarded as-is on flush.
 */
function createRecordingStream(
  sessionId: string,
): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let pending = "";

  const forwardEvent = (
    controller: TransformStreamDefaultController<Uint8Array>,
    rawEvent: string,
  ) => {
    const event = rawEvent.trim();
    if (!event) {
      return;
    }
    const isEventBlock = event
      .split("\n")
      .some((line) => line.startsWith("data:") || line.startsWith("event:"));
    if (!isEventBlock) {
      // Keepalive/comment block: pass through without consuming a sequence.
      controller.enqueue(encoder.encode(`${event}${EVENT_DELIMITER}`));
      return;
    }
    const cleanEvent = event
      .split("\n")
      .filter((line) => !line.startsWith("id:"))
      .join("\n");
    const seq = recordEvent(sessionId, cleanEvent);
    controller.enqueue(
      encoder.encode(`id: ${seq}\n${cleanEvent}${EVENT_DELIMITER}`),
    );
  };

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      pending += decoder.decode(chunk, { stream: true });

      let boundary = pending.indexOf(EVENT_DELIMITER);
      while (boundary !== -1) {
        forwardEvent(controller, pending.slice(0, boundary));
        pending = pending.slice(boundary + EVENT_DELIMITER.length);
        boundary = pending.indexOf(EVENT_DELIMITER);
      }
    },
    flush(controller) {
      if (pending.trim()) {
        forwardEvent(controller, pending);
      }
      pending = "";
    },
  });
}

export function createReplayingStream(
  upstream: ReadableStream<Uint8Array>,
  sessionId: string,
  afterSeq?: number,
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let clientDisconnected = false;

  return new ReadableStream<Uint8Array>({
    start(controller) {
      // Replay only events after the client's cursor, then go live.
      const replay = replayBufferedEvents(sessionId, afterSeq);
      if (replay) {
        controller.enqueue(encoder.encode(replay));
      }

      void (async () => {
        const reader = upstream
          .pipeThrough(createRecordingStream(sessionId))
          .getReader();

        try {
          while (!clientDisconnected) {
            const { done, value } = await reader.read();
            if (done) {
              break;
            }
            controller.enqueue(value);
          }
          controller.close();
        } catch {
          try {
            controller.close();
          } catch {
            // The response body was already cancelled by the client.
          }
        }
      })();
    },
    cancel() {
      clientDisconnected = true;
    },
  });
}

/** Test seam: clears the per-process buffers. */
export function resetReplayBuffers(): void {
  replayBuffers.clear();
}
