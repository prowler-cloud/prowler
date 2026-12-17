import { afterEach, describe, expect, it } from "vitest";

import {
  createReplayingStream,
  recordEvent,
  replayBufferedEvents,
  resetReplayBuffers,
} from "./replay-buffer";

const encoder = new TextEncoder();

const sseStream = (text: string) =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(text));
      controller.close();
    },
  });

const drain = async (stream: ReadableStream<Uint8Array>) =>
  new Response(stream).text();

afterEach(() => {
  resetReplayBuffers();
});

describe("replay buffer", () => {
  it("should keep only the last 50 events per session", () => {
    for (let index = 0; index < 55; index += 1) {
      recordEvent("session-cap", `event: e\ndata: ${index}`);
    }

    const events = Array.from(
      { length: 50 },
      (_, offset) => `id: ${offset + 6}\nevent: e\ndata: ${offset + 5}`,
    );
    expect(replayBufferedEvents("session-cap", 0)).toBe(
      `${events.join("\n\n")}\n\n`,
    );
  });

  it("should record an event split across upstream chunks as one event", async () => {
    await drain(
      createReplayingStream(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode("event: m\nda"));
            controller.enqueue(encoder.encode('ta: {"v":1}\n\n'));
            controller.close();
          },
        }),
        "session-split",
      ),
    );

    expect(replayBufferedEvents("session-split", 0)).toBe(
      'id: 1\nevent: m\ndata: {"v":1}\n\n',
    );
  });

  it("should not replay anything on the first connection", async () => {
    const live = 'event: message.delta\ndata: {"v":1}\n\n';

    const text = await drain(
      createReplayingStream(sseStream(live), "session-fresh"),
    );

    expect(text).toBe(`id: 1\n${live}`);
  });

  it("should replay buffered events before the live stream on reconnect", async () => {
    await drain(
      createReplayingStream(
        sseStream('event: message.delta\ndata: {"v":1}\n\n'),
        "session-replay",
      ),
    );

    const live = "event: message.end\ndata: {}\n\n";
    const text = await drain(
      createReplayingStream(sseStream(live), "session-replay", 0),
    );

    expect(text).toBe(
      'id: 1\nevent: message.delta\ndata: {"v":1}\n\n' + `id: 2\n${live}`,
    );
  });

  it("should replay only events after the client cursor on reconnect", () => {
    recordEvent("session-cursor", 'event: message.delta\ndata: {"v":1}');
    recordEvent("session-cursor", "event: message.end\ndata: {}");

    expect(replayBufferedEvents("session-cursor", 1)).toBe(
      "id: 2\nevent: message.end\ndata: {}\n\n",
    );
  });

  it("should not replay a previous run's terminal event on a fresh subscription", () => {
    recordEvent("session-terminal", 'event: message.delta\ndata: {"v":1}');
    recordEvent("session-terminal", "event: message.end\ndata: {}");

    expect(replayBufferedEvents("session-terminal")).toBe("");
  });

  it("should evict the oldest session beyond the tracked-session cap", () => {
    for (let index = 0; index < 200; index += 1) {
      recordEvent(`session-old-${index}`, "event: e\ndata: {}");
    }
    recordEvent("session-new", "event: new\ndata: {}");

    expect(replayBufferedEvents("session-old-0", 0)).toBe("");
    expect(replayBufferedEvents("session-new", 0)).toContain("event: new");
  });
});
