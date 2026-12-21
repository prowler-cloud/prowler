import { describe, expect, it } from "vitest";

import { isLoopbackHost } from "./loopback";

describe("isLoopbackHost", () => {
  it.each([
    "localhost",
    "localhost:57901",
    "127.0.0.1:1234",
    "127.8.9.10",
    "[::1]:8080",
  ])("treats %s as loopback", (host) => {
    expect(isLoopbackHost(host)).toBe(true);
  });

  it.each([
    "claude.ai",
    "localhost.evil.com",
    "127.0.0.1.evil.com",
    "localhost@evil.com",
    "128.0.0.1",
    "",
  ])("treats %s as not loopback", (host) => {
    expect(isLoopbackHost(host)).toBe(false);
  });
});
