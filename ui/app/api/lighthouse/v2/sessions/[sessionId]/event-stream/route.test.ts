import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { GET } from "./route";

const { authMock } = vi.hoisted(() => ({ authMock: vi.fn() }));

vi.mock("@/auth.config", () => ({ auth: authMock }));
vi.mock("@/lib/helper", () => ({
  apiBaseUrl: "https://api.example.com/api/v1",
}));

function callRoute(
  sessionId = "session-1",
  url = "http://localhost/api",
  headers?: Record<string, string>,
) {
  return GET(new Request(url, { headers }), {
    params: Promise.resolve({ sessionId }),
  });
}

describe("GET /api/lighthouse/v2/sessions/[sessionId]/event-stream", () => {
  beforeEach(() => {
    authMock.mockResolvedValue({ accessToken: "token-123" });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it("returns 401 without ever calling upstream when unauthenticated", async () => {
    authMock.mockResolvedValue(null);
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const response = await callRoute();

    expect(response.status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("proxies the upstream SSE body same-origin with bearer auth", async () => {
    const upstreamBody = new ReadableStream({
      start(controller) {
        controller.enqueue(
          new TextEncoder().encode(
            'event: message.delta\ndata: {"content":"hi"}\n\n',
          ),
        );
        controller.close();
      },
    });
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(upstreamBody, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const response = await callRoute("session-1");

    // Token is attached server-side (Bearer header), never in the URL.
    expect(fetchMock).toHaveBeenCalledWith(
      "https://api.example.com/api/v1/lighthouse/sessions/session-1/event-stream",
      expect.objectContaining({
        method: "GET",
        cache: "no-store",
        headers: expect.objectContaining({
          Accept: "text/event-stream",
          Authorization: "Bearer token-123",
        }),
        // Client disconnects propagate to the upstream connection.
        signal: expect.any(AbortSignal),
      }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/event-stream");
    expect(response.headers.get("x-accel-buffering")).toBe("no");
    // Live events stream through with a sequence id on a first connection.
    await expect(response.text()).resolves.toBe(
      'id: 1\nevent: message.delta\ndata: {"content":"hi"}\n\n',
    );
  });

  it("replays the buffered tail to a reconnecting client before live events", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(
                new TextEncoder().encode(
                  'event: message.delta\ndata: {"content":"hi"}\n\n',
                ),
              );
              controller.close();
            },
          }),
          {
            status: 200,
            headers: { "content-type": "text/event-stream" },
          },
        ),
      ),
    );

    // First connection drains the stream, which records its events.
    await (await callRoute("session-replay")).text();

    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(
                new TextEncoder().encode("event: message.end\ndata: {}\n\n"),
              );
              controller.close();
            },
          }),
          {
            status: 200,
            headers: { "content-type": "text/event-stream" },
          },
        ),
      ),
    );

    const reconnected = await callRoute(
      "session-replay",
      "http://localhost/api",
      { "last-event-id": "0" },
    );
    const text = await reconnected.text();

    expect(text).toBe(
      'id: 1\nevent: message.delta\ndata: {"content":"hi"}\n\n' +
        "id: 2\nevent: message.end\ndata: {}\n\n",
    );
  });

  it("does not replay buffered events to a fresh subscription without a cursor", async () => {
    const streamWith = (body: string) =>
      vi.fn().mockResolvedValue(
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(body));
              controller.close();
            },
          }),
          { status: 200, headers: { "content-type": "text/event-stream" } },
        ),
      );

    vi.stubGlobal(
      "fetch",
      streamWith(
        'event: message.delta\ndata: {"content":"hi"}\n\n' +
          "event: message.end\ndata: {}\n\n",
      ),
    );
    await (await callRoute("session-fresh-run")).text();

    vi.stubGlobal(
      "fetch",
      streamWith('event: message.delta\ndata: {"content":"next"}\n\n'),
    );
    const fresh = await callRoute("session-fresh-run");

    await expect(fresh.text()).resolves.toBe(
      'id: 3\nevent: message.delta\ndata: {"content":"next"}\n\n',
    );
  });

  it("forwards the upstream status when the stream cannot be opened", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("not found", { status: 404 })),
    );

    const response = await callRoute("missing");

    expect(response.status).toBe(404);
  });

  it("returns 502 when the upstream API is unreachable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new Error("ECONNREFUSED")),
    );

    const response = await callRoute();

    expect(response.status).toBe(502);
  });
});
