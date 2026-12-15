/** Read model for device events returned by `GET /api/events`. */

export const EVENTS_ENDPOINT = "/api/events";
export const EVENTS_REQUEST_TIMEOUT_MS = 5_000;

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
const PLATFORMS = ["linux", "windows", "macos"] as const;

export type Severity = (typeof SEVERITIES)[number];
export type Platform = (typeof PLATFORMS)[number];

export interface DeviceEvent {
  id: string;
  hostname: string;
  platform: Platform;
  event_id: string;
  event_type: string;
  severity: Severity;
  message: string;
  occurred_at: string;
  received_at: string;
  synthetic: boolean;
  username?: string | null;
  source_ip?: string | null;
}

export class EventsEndpointError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number) {
    super(`The events endpoint responded with HTTP ${statusCode}.`);
    this.name = "EventsEndpointError";
    this.statusCode = statusCode;
  }
}

export class InvalidEventsPayloadError extends Error {
  constructor() {
    super("The events endpoint returned a response the panel does not understand.");
    this.name = "InvalidEventsPayloadError";
  }
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function isDeviceEvent(value: unknown): value is DeviceEvent {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;

  return (
    ["id", "hostname", "event_id", "event_type", "message"].every((key) =>
      isString(record[key])
    ) &&
    (PLATFORMS as readonly unknown[]).includes(record.platform) &&
    (SEVERITIES as readonly unknown[]).includes(record.severity) &&
    isString(record.occurred_at) &&
    !Number.isNaN(Date.parse(record.occurred_at)) &&
    isString(record.received_at) &&
    !Number.isNaN(Date.parse(record.received_at)) &&
    typeof record.synthetic === "boolean" &&
    [record.username, record.source_ip].every(
      (value) => value === undefined || value === null || isString(value)
    )
  );
}

/** Parse the API body, rejecting anything that is not the documented contract. */
export function parseEvents(payload: unknown): DeviceEvent[] {
  if (
    typeof payload !== "object" ||
    payload === null ||
    !("events" in payload) ||
    !Array.isArray(payload.events) ||
    !payload.events.every(isDeviceEvent)
  ) {
    throw new InvalidEventsPayloadError();
  }

  return payload.events;
}

export async function fetchEvents(
  signal: AbortSignal,
  sessionToken: string,
  limit = 20,
  timeoutMs: number = EVENTS_REQUEST_TIMEOUT_MS
): Promise<DeviceEvent[]> {
  const response = await fetch(`${EVENTS_ENDPOINT}?limit=${limit}`, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]),
    cache: "no-store",
    redirect: "error",
    headers: { Accept: "application/json", Authorization: `Bearer ${sessionToken}` },
  });

  if (!response.ok) {
    throw new EventsEndpointError(response.status);
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new InvalidEventsPayloadError();
  }

  return parseEvents(payload);
}

export function describeEventsError(error: Error): string {
  if (error.name === "EventsEndpointError" && (error as EventsEndpointError).statusCode === 401) {
    return "Your session has ended. Sign in again.";
  }
  if (error.name === "TimeoutError") {
    return `The events endpoint did not answer within ${EVENTS_REQUEST_TIMEOUT_MS / 1_000} seconds.`;
  }
  // Compared by name so the check also holds across separately loaded module copies.
  if (error.name === "EventsEndpointError" && (error as EventsEndpointError).statusCode === 503) {
    return "The event store is unavailable. Check PostgreSQL availability.";
  }
  if (error.name === "TypeError") {
    return "The events endpoint could not be reached through the API proxy.";
  }

  return error.message;
}
