import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";

import {
  fetchHealth,
  HealthEndpointError,
  UnexpectedHealthStatusError,
} from "../src/api/health.ts";

const originalFetch = globalThis.fetch;

function respondWith(status: number, body: string): void {
  globalThis.fetch = async () =>
    new Response(body, {
      status,
      headers: { "Content-Type": "application/json" },
    });
}

function check(expectedStatus: "ok" | "ready") {
  const endpoint =
    expectedStatus === "ok" ? "/api/health/live" : "/api/health/ready";
  return fetchHealth(endpoint, new AbortController().signal, expectedStatus);
}

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("fetchHealth", () => {
  it("accepts the liveness contract", async () => {
    respondWith(200, '{"status":"ok","version":"0.1.0"}');

    const result = await check("ok");

    assert.equal(result.statusCode, 200);
    assert.deepEqual(result.payload, { status: "ok", version: "0.1.0" });
  });

  it("accepts the readiness contract", async () => {
    respondWith(200, '{"status":"ready","version":"0.1.0"}');

    const result = await check("ready");

    assert.equal(result.endpoint, "/api/health/ready");
    assert.deepEqual(result.payload, { status: "ready", version: "0.1.0" });
  });

  for (const [label, body] of [
    ["an unknown status value", '{"status":"degraded","version":"0.1.0"}'],
    ["the liveness status on the readiness endpoint", '{"status":"ok","version":"0.1.0"}'],
    ["a body without a status field", '{"version":"0.1.0"}'],
    ["a non-JSON body", "<!doctype html><title>proxy</title>"],
    ["an empty body", ""],
  ]) {
    it(`rejects a successful HTTP response with ${label}`, async () => {
      respondWith(200, body);

      await assert.rejects(check("ready"), (error: unknown) => {
        assert.ok(error instanceof UnexpectedHealthStatusError);
        assert.equal(error.statusCode, 200);
        assert.match(error.message, /expected "ready"/);
        assert.ok(!error.message.includes("<"), "message must not echo markup");
        return true;
      });
    });
  }

  it("keeps reporting HTTP failures as HealthEndpointError", async () => {
    respondWith(503, '{"detail":"Service is not ready"}');

    await assert.rejects(check("ready"), (error: unknown) => {
      assert.ok(error instanceof HealthEndpointError);
      assert.equal(error.statusCode, 503);
      assert.deepEqual(error.payload, { detail: "Service is not ready" });
      return true;
    });
  });
});
