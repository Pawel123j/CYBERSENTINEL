import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, afterEach, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";

import {
  ALERT_TRANSITIONS,
  fetchAlerts,
  parseAlerts,
  updateAlertStatus,
  type Alert,
} from "../src/api/alerts.ts";
import { canTriage, login, parseLogin, type Session } from "../src/api/auth.ts";
import { ApiError, describeApiError, InvalidPayloadError } from "../src/api/client.ts";
import {
  nextStatuses,
  parseIncidentDetail,
  parseIncidents,
  updateIncidentStatus,
  type IncidentDetail,
} from "../src/api/incidents.ts";

const FRONTEND = join(dirname(fileURLToPath(import.meta.url)), "..");
const originalFetch = globalThis.fetch;
const TOKEN = "s".repeat(43);

const alert: Alert = {
  id: "7d4e2c1a-0000-4000-8000-000000000001",
  rule_id: "CS-001",
  title: "Password guessing against one host",
  description: "At least 5 failed logins from 203.0.113.50 against lab-linux-01 within 300 seconds.",
  severity: "high",
  risk_score: 80,
  mitre_technique: "T1110.001",
  mitre_name: "Brute Force: Password Guessing",
  hostname: "lab-linux-01",
  group_key: "203.0.113.50",
  status: "open",
  event_count: 6,
  first_seen_at: "2026-03-01T08:00:03Z",
  last_seen_at: "2026-03-01T08:01:26Z",
  incident_id: null,
  synthetic: true,
};

const incident: IncidentDetail = {
  id: "7d4e2c1a-0000-4000-8000-0000000000aa",
  title: "SSH password guessing on lab-linux-01",
  severity: "high",
  status: "investigating",
  created_by: "analyst",
  created_at: "2026-03-01T08:10:00Z",
  updated_at: "2026-03-01T08:12:00Z",
  alert_count: 1,
  alerts: [{ ...alert, status: "acknowledged", incident_id: "7d4e2c1a-0000-4000-8000-0000000000aa" }],
  timeline: [
    {
      id: "7d4e2c1a-0000-4000-8000-0000000000b1",
      kind: "created",
      body: "Incident opened by analyst",
      author: "analyst",
      created_at: "2026-03-01T08:10:00Z",
    },
    {
      id: "7d4e2c1a-0000-4000-8000-0000000000b2",
      kind: "status_change",
      body: "open -> investigating",
      author: "analyst",
      created_at: "2026-03-01T08:12:00Z",
    },
  ],
};

function summaryOf(detail: IncidentDetail): Omit<IncidentDetail, "alerts" | "timeline"> {
  const summary: Partial<IncidentDetail> = { ...detail };
  delete summary.alerts;
  delete summary.timeline;
  return summary as Omit<IncidentDetail, "alerts" | "timeline">;
}

function session(role: Session["role"]): Session {
  return { token: TOKEN, expiresAt: "2026-03-01T16:00:00Z", username: role, role };
}

let server: ViteDevServer;
let AlertsPanel: ComponentType<{ session: Session; onIncidentCreated: (id: string) => void }>;
let IncidentsPanel: ComponentType<{
  session: Session;
  selectedId: string | null;
  onSelect: (id: string) => void;
}>;

before(async () => {
  server = await createServer({
    configFile: join(FRONTEND, "vite.config.ts"),
    root: FRONTEND,
    appType: "custom",
    logLevel: "silent",
    server: { middlewareMode: true, hmr: false },
  });
  ({ AlertsPanel, IncidentsPanel } = await server.ssrLoadModule("/src/SocWorkspace.tsx"));
});

after(async () => {
  await server.close();
});

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function render(element: ReturnType<typeof createElement>, data: [unknown[], unknown][]): string {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false, enabled: false } },
  });
  for (const [key, value] of data) client.setQueryData(key, value);
  return renderToStaticMarkup(createElement(QueryClientProvider, { client }, element));
}

describe("auth API", () => {
  it("parses a login and sends credentials only in the body", async () => {
    globalThis.fetch = async (input, init) => {
      assert.equal(String(input), "/api/auth/login");
      assert.equal(init?.method, "POST");
      assert.equal(new Headers(init?.headers).get("Authorization"), null);
      assert.deepEqual(JSON.parse(String(init?.body)), { username: "analyst", password: "pw" });
      return new Response(
        JSON.stringify({
          token: TOKEN,
          token_type: "bearer",
          expires_at: "2026-03-01T16:00:00Z",
          user: { username: "analyst", role: "analyst" },
        }),
        { status: 200 }
      );
    };
    assert.deepEqual(await login("analyst", "pw"), session("analyst"));
  });

  it("rejects an unknown role", () => {
    assert.throws(
      () =>
        parseLogin({
          token: TOKEN,
          expires_at: "2026-03-01T16:00:00Z",
          user: { username: "x", role: "root" },
        }),
      InvalidPayloadError
    );
  });

  it("reports wrong credentials as an API error with the server detail", async () => {
    globalThis.fetch = async () =>
      new Response('{"detail":"Invalid username or password"}', { status: 401 });
    await assert.rejects(
      login("analyst", "wrong"),
      (error: unknown) => error instanceof ApiError && error.statusCode === 401
    );
  });

  it("only analysts and admins triage", () => {
    assert.equal(canTriage(session("viewer")), false);
    assert.equal(canTriage(session("analyst")), true);
    assert.equal(canTriage(session("admin")), true);
  });

  it("explains forbidden and expired sessions", () => {
    assert.match(describeApiError(new ApiError(401, null)), /Sign in again/);
    assert.equal(
      describeApiError(new ApiError(403, "Requires the analyst role")),
      "Requires the analyst role"
    );
  });
});

describe("alerts API", () => {
  it("lists alerts with the bearer token and status filter", async () => {
    globalThis.fetch = async (input, init) => {
      assert.equal(String(input), "/api/alerts?limit=100&status=open");
      assert.equal(new Headers(init?.headers).get("Authorization"), `Bearer ${TOKEN}`);
      return new Response(JSON.stringify({ alerts: [alert] }), { status: 200 });
    };
    assert.deepEqual(await fetchAlerts(new AbortController().signal, TOKEN, "open"), [alert]);
  });

  it("patches the status", async () => {
    globalThis.fetch = async (input, init) => {
      assert.equal(String(input), `/api/alerts/${alert.id}`);
      assert.equal(init?.method, "PATCH");
      assert.deepEqual(JSON.parse(String(init?.body)), { status: "acknowledged" });
      return new Response(JSON.stringify({ ...alert, status: "acknowledged" }), { status: 200 });
    };
    assert.equal((await updateAlertStatus(TOKEN, alert.id, "acknowledged")).status, "acknowledged");
  });

  for (const [label, payload] of [
    ["a missing list", {}],
    ["a fractional risk score", { alerts: [{ ...alert, risk_score: 7.5 }] }],
    ["an unknown status", { alerts: [{ ...alert, status: "snoozed" }] }],
  ] as const) {
    it(`rejects ${label}`, () => {
      assert.throws(() => parseAlerts(payload), InvalidPayloadError);
    });
  }

  it("offers the same transitions as the API", () => {
    assert.deepEqual(ALERT_TRANSITIONS.acknowledged, ["resolved", "false_positive"]);
    assert.deepEqual(ALERT_TRANSITIONS.resolved, ["open"]);
  });
});

describe("incidents API", () => {
  it("parses details and lists", () => {
    assert.deepEqual(parseIncidentDetail(incident), incident);
    const summary = summaryOf(incident);
    assert.deepEqual(parseIncidents({ incidents: [summary] }), [summary]);
    assert.throws(
      () => parseIncidentDetail({ ...incident, timeline: [{ kind: "chat" }] }),
      InvalidPayloadError
    );
  });

  it("moves forward only", () => {
    assert.deepEqual(nextStatuses("open"), ["investigating", "contained", "closed"]);
    assert.deepEqual(nextStatuses("contained"), ["closed"]);
    assert.deepEqual(nextStatuses("closed"), []);
  });

  it("sends a closing note", async () => {
    globalThis.fetch = async (_input, init) => {
      assert.deepEqual(JSON.parse(String(init?.body)), { status: "closed", note: "done" });
      return new Response(JSON.stringify({ ...incident, status: "closed" }), { status: 200 });
    };
    assert.equal((await updateIncidentStatus(TOKEN, incident.id, "closed", "done")).status, "closed");
  });
});

describe("SOC workspace", () => {
  it("shows alerts with ATT&CK mapping and triage actions for analysts", () => {
    const html = render(
      createElement(AlertsPanel, { session: session("analyst"), onIncidentCreated: () => {} }),
      [[["alerts", "open"], [alert]]]
    );
    assert.match(html, /Alert queue/);
    assert.match(html, /data-alert-rule="CS-001"/);
    assert.match(html, /T1110\.001/);
    assert.match(html, />80</);
    assert.match(html, />Acknowledge</);
    assert.match(html, /type="checkbox"/);
  });

  it("gives viewers a read-only queue", () => {
    const html = render(
      createElement(AlertsPanel, { session: session("viewer"), onIncidentCreated: () => {} }),
      [[["alerts", "open"], [alert]]]
    );
    assert.match(html, /Password guessing against one host/);
    assert.doesNotMatch(html, />Acknowledge</);
    assert.doesNotMatch(html, /type="checkbox"/);
  });

  it("renders an incident timeline with the next allowed statuses", () => {
    const summary = summaryOf(incident);
    const html = render(
      createElement(IncidentsPanel, {
        session: session("analyst"),
        selectedId: incident.id,
        onSelect: () => {},
      }),
      [
        [["incidents"], [summary]],
        [["incident", incident.id], incident],
      ]
    );
    assert.match(html, /open -&gt; investigating/);
    assert.match(html, /Add note/);
    assert.match(html, /<option value="contained">Contained<\/option>/);
    assert.doesNotMatch(html, /<option value="open">/);
  });

  it("hides editing on closed incidents", () => {
    const closed = { ...incident, status: "closed" as const };
    const html = render(
      createElement(IncidentsPanel, {
        session: session("admin"),
        selectedId: incident.id,
        onSelect: () => {},
      }),
      [
        [["incidents"], []],
        [["incident", incident.id], closed],
      ]
    );
    assert.doesNotMatch(html, /Add note/);
  });
});
