/**
 * Per-session ring buffer of the last SSE events, replayed to a reconnecting
 * client before the live stream. The upstream API publishes SSE with no
 * replay buffer, so without this a dropped connection loses the tail of the
 * run it missed. Replayed events may repeat what the client already saw;
 * the chat reconciles from the persisted messages on message.end or error.
 */

const REPLAY_CAPACITY = 50;
const MAX_TRACKED_SESSIONS = 200;
const EVENT_DELIMITER = "\n\n";

const replayBuffers = new Map<string, string[]>();

export function recordEvent(sessionId: string, event: string): void {
  let buffer = replayBuffers.get(sessionId);

  if (!buffer) {
    if (replayBuffers.size >= MAX_TRACKED_SESSIONS) {
      // Evict the oldest session so the per-process buffer stays bounded.
      const oldest = replayBuffers.keys().next();
      if (!oldest.done) {
        replayBuffers.delete(oldest.value);
      }
    }
    buffer = [];
    replayBuffers.set(sessionId, buffer);
  }

  buffer.push(event);
  if (buffer.length > REPLAY_CAPACITY) {
    buffer.splice(0, buffer.length - REPLAY_CAPACITY);
  }
}

export function replayBufferedEvents(sessionId: string): string {
  const buffer = replayBuffers.get(sessionId);
  if (!buffer?.length) {
    return "";
  }
  return `${buffer.join(EVENT_DELIMITER)}${EVENT_DELIMITER}`;
}

/**
 * Bytes pass through untouched for low-latency streaming while complete SSE
 * events feed the buffer; a trailing partial event is discarded (the
 * upstream always ends events with a blank line).
 */
function createRecordingStream(
  sessionId: string,
): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder();
  let pending = "";

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      controller.enqueue(chunk);
      pending += decoder.decode(chunk, { stream: true });

      let boundary = pending.indexOf(EVENT_DELIMITER);
      while (boundary !== -1) {
        const event = pending.slice(0, boundary).trim();
        pending = pending.slice(boundary + EVENT_DELIMITER.length);
        if (event) {
          recordEvent(sessionId, event);
        }
        boundary = pending.indexOf(EVENT_DELIMITER);
      }
    },
  });
}

export function createReplayingStream(
  upstream: ReadableStream<Uint8Array>,
  sessionId: string,
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let clientDisconnected = false;

  return new ReadableStream<Uint8Array>({
    start(controller) {
      // Replay first so a reconnecting client recovers the events its
      // dropped connection missed; the live stream follows.
      const replay = replayBufferedEvents(sessionId);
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
