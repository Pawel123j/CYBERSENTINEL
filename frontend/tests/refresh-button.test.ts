import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";

const FRONTEND = join(dirname(fileURLToPath(import.meta.url)), "..");
let server: ViteDevServer;
let App: ComponentType;

before(async () => {
  server = await createServer({
    configFile: join(FRONTEND, "vite.config.ts"),
    root: FRONTEND,
    appType: "custom",
    logLevel: "silent",
    server: { middlewareMode: true, hmr: false },
  });
  ({ default: App } = await server.ssrLoadModule("/src/App.tsx"));
});

after(async () => {
  await server.close();
});

/** Render the panel after both checks succeeded, optionally with a refresh in flight. */
function renderPanel(refreshing: boolean): string {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  client.setQueryData(["health", "live"], {
    endpoint: "/api/health/live",
    statusCode: 200,
    checkedAt: "2026-01-01T00:00:00.000Z",
    payload: { status: "ok", version: "0.1.0" },
  });
  client.setQueryData(["health", "ready"], {
    endpoint: "/api/health/ready",
    statusCode: 200,
    checkedAt: "2026-01-01T00:00:00.000Z",
    payload: { status: "ready", version: "0.1.0" },
  });
  client.setQueryData(["events"], []);
  if (refreshing) {
    client.getQueryCache().find({ queryKey: ["health", "ready"] })?.setState({
      fetchStatus: "fetching",
    });
  }

  return renderToStaticMarkup(
    createElement(QueryClientProvider, { client }, createElement(App))
  );
}

function refreshButton(markup: string): string {
  const match = markup.match(/<button[^>]*>[^<]*<\/button>/);
  assert.ok(match, "the panel renders a refresh button");
  return match[0];
}

describe("refresh button keyboard focus", () => {
  it("is an enabled button when idle", () => {
    const button = refreshButton(renderPanel(false));

    assert.match(button, />Check again</);
    assert.doesNotMatch(button, /\sdisabled=/);
    assert.match(button, /aria-disabled="false"/);
  });

  it("stays focusable and announces busy while a refresh runs", () => {
    const button = refreshButton(renderPanel(true));

    assert.match(button, />Checking endpoints…</);
    // A disabled button drops keyboard focus to <body> on every refresh.
    assert.doesNotMatch(button, /\sdisabled=/);
    assert.match(button, /aria-disabled="true"/);
  });
});
