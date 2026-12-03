import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";

import {
  describeHealthError,
  fetchHealth,
  HEALTH_REQUEST_TIMEOUT_MS,
  HealthEndpointError,
} from "../src/api/health.ts";

const originalFetch = globalThis.fetch;
const openSockets = new Set<ReturnType<typeof setInterval>>();

/** A backend that accepted the request but never answers; honours abort like fetch. */
function neverAnswer(): void {
  globalThis.fetch = (_input, init) =>
    new Promise((_resolve, reject) => {
      // Like an open socket, keep the event loop alive until aborted.
      const openSocket = setInterval(() => undefined, 1_000);
      openSockets.add(openSocket);
      const signal = init?.signal;
      signal?.addEventListener(
        "abort",
        () => {
          clearInterval(openSocket);
          reject(signal.reason);
        },
        { once: true }
      );
    });
}

afterEach(() => {
  globalThis.fetch = originalFetch;
  openSockets.forEach(clearInterval);
  openSockets.clear();
});

describe("health check against a backend that stopped answering", () => {
  it("gives up after the request timeout", { timeout: 2_000 }, async () => {
    neverAnswer();

    await assert.rejects(
      fetchHealth("/api/health/live", new AbortController().signal, "ok", 50),
      (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.equal(error.name, "TimeoutError");
        return true;
      }
    );
  });

  it("still honours cancellation by the caller", { timeout: 2_000 }, async () => {
    neverAnswer();
    const controller = new AbortController();

    const pending = fetchHealth("/api/health/live", controller.signal, "ok");
    controller.abort();

    await assert.rejects(pending, (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.equal(error.name, "AbortError");
      return true;
    });
  });

  it("bounds a request below the 15 s refresh and above the 3 s readiness bound", () => {
    assert.ok(HEALTH_REQUEST_TIMEOUT_MS > 3_000);
    assert.ok(HEALTH_REQUEST_TIMEOUT_MS * 2 + 750 < 15_000);
  });
});

describe("describeHealthError", () => {
  const timeout = new DOMException("signal timed out", "TimeoutError");

  for (const [label, error, expected] of [
    ["a timeout", timeout, "The endpoint did not answer within 5 seconds."],
    [
      "a proxy 502",
      new HealthEndpointError(502, null),
      "The API proxy could not reach the backend (HTTP 502).",
    ],
    [
      "a proxy 504",
      new HealthEndpointError(504, null),
      "The API proxy could not reach the backend (HTTP 504).",
    ],
    [
      "a backend 503",
      new HealthEndpointError(503, { detail: "Service is not ready" }),
      "The backend responded with HTTP 503.",
    ],
    [
      "a browser network error",
      new TypeError("Failed to fetch"),
      "The endpoint could not be reached through the API proxy.",
    ],
  ] as const) {
    it(`describes ${label}`, () => {
      assert.equal(describeHealthError(error), expected);
    });
  }
});
