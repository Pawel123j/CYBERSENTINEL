import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, afterEach, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";

import {
  EventsEndpointError,
  fetchEvents,
  InvalidEventsPayloadError,
  parseEvents,
  type DeviceEvent,
} from "../src/api/events.ts";

const FRONTEND = join(dirname(fileURLToPath(import.meta.url)), "..");
const originalFetch = globalThis.fetch;

const storedEvent: DeviceEvent = {
  id: "3f0c3a51-5a0e-4c38-9a59-2f1b8f8b8c01",
  hostname: "lab-synthetic-01",
  platform: "linux",
  event_id: "synthetic-0001",
  event_type: "auth.login_failed",
  severity: "low",
  message: "Synthetic: failed SSH login for user demo from 192.0.2.10",
  occurred_at: "2026-01-01T08:00:00Z",
  received_at: "2026-12-07T20:40:00.123456Z",
  synthetic: true,
};

let server: ViteDevServer;
let App: ComponentType;
let Panel: ComponentType<{ query: ReturnType<typeof useQuery<DeviceEvent[], Error>> }>;

function LoadedPanel() {
  const query = useQuery<DeviceEvent[], Error>({ queryKey: ["events"], enabled: false });
  return createElement(Panel, { query });
}

before(async () => {
  server = await createServer({
    configFile: join(FRONTEND, "vite.config.ts"),
    root: FRONTEND,
    appType: "custom",
    logLevel: "silent",
    server: { middlewareMode: true, hmr: false },
  });
  ({ EventsPanel: Panel } = await server.ssrLoadModule("/src/EventsPanel.tsx"));
  ({ default: App } = await server.ssrLoadModule("/src/App.tsx"));
});

after(async () => {
  await server.close();
});

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function renderWithEvents(events: DeviceEvent[] | Error): string {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false, retryOnMount: false } },
  });
  if (events instanceof Error) {
    client.getQueryCache().build(client, { queryKey: ["events"] }).setState({
      status: "error",
      error: events,
      fetchStatus: "idle",
    });
  } else {
    client.setQueryData(["events"], events);
  }

  return renderToStaticMarkup(
    createElement(QueryClientProvider, { client }, createElement(LoadedPanel))
  );
}

describe("parseEvents", () => {
  it("accepts the documented list contract", () => {
    assert.deepEqual(parseEvents({ events: [storedEvent] }), [storedEvent]);
  });

  for (const [label, payload] of [
    ["a missing events array", {}],
    ["an unknown severity", { events: [{ ...storedEvent, severity: "urgent" }] }],
    ["a non-boolean synthetic flag", { events: [{ ...storedEvent, synthetic: "yes" }] }],
    ["an unparseable timestamp", { events: [{ ...storedEvent, occurred_at: "soon" }] }],
    ["a numeric source address", { events: [{ ...storedEvent, source_ip: 3221225994 }] }],
  ] as const) {
    it(`rejects ${label}`, () => {
      assert.throws(() => parseEvents(payload), InvalidEventsPayloadError);
    });
  }
});

describe("fetchEvents", () => {
  it("reads events from the real API path", async () => {
    let requested = "";
    globalThis.fetch = async (input, init) => {
      assert.equal(new Headers(init?.headers).get("Authorization"), `Bearer ${"s".repeat(43)}`);
      assert.equal(init?.redirect, "error");
      assert.equal(init?.cache, "no-store");
      requested = String(input);
      return new Response(JSON.stringify({ events: [storedEvent] }), { status: 200 });
    };

    const events = await fetchEvents(new AbortController().signal, "s".repeat(43));

    assert.equal(requested, "/api/events?limit=20");
    assert.deepEqual(events, [storedEvent]);
  });

  it("reports a store outage as an endpoint error", async () => {
    globalThis.fetch = async () =>
      new Response('{"detail":"Event store is unavailable"}', { status: 503 });

    await assert.rejects(
      fetchEvents(new AbortController().signal, "s".repeat(43)),
      (error: unknown) => error instanceof EventsEndpointError && error.statusCode === 503
    );
  });
});

describe("events panel", () => {
  it("starts signed out even with previously cached records", () => {
    const client = new QueryClient();
    client.setQueryData(["events"], [storedEvent]);
    const html = renderToStaticMarkup(
      createElement(QueryClientProvider, { client }, createElement(App))
    );
    assert.match(html, /Sign in/);
    assert.match(html, /autoComplete="current-password"|autocomplete="current-password"/);
    assert.doesNotMatch(html, /lab-synthetic-01/);
  });

  it("shows a stored event with its device and a synthetic label", () => {
    const markup = renderWithEvents([
      { ...storedEvent, username: "demo", source_ip: "192.0.2.10" },
    ]);

    assert.match(markup, /Recent device events/);
    assert.match(markup, /data-event-id="synthetic-0001"/);
    assert.match(markup, /lab-synthetic-01/);
    assert.match(markup, /failed SSH login for user demo from 192\.0\.2\.10/);
    assert.match(markup, />Synthetic</);
    assert.match(markup, />low</);
    assert.match(markup, /user demo · from 192\.0\.2\.10/);
  });

  it("explains how to send the first event when the store is empty", () => {
    const markup = renderWithEvents([]);

    assert.match(markup, /No events have been received yet/);
    assert.match(markup, /scripts\/send_synthetic_event\.py/);
    assert.doesNotMatch(markup, /data-event-id=/);
  });

  it("reports an unavailable event store instead of an empty list", () => {
    const markup = renderWithEvents(new EventsEndpointError(503));

    assert.match(markup, /The event store is unavailable/);
    assert.doesNotMatch(markup, /No events have been received yet/);
  });
});
