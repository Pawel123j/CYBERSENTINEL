export type HealthStatus = "ok" | "ready";

/**
 * Upper bound for one health request. Above the backend's 3 s readiness bound,
 * and small enough that the request plus one retry ends before the next 15 s
 * refresh, so a backend that stops answering is reported instead of hanging.
 */
export const HEALTH_REQUEST_TIMEOUT_MS = 5_000;

const GATEWAY_STATUS_CODES = new Set([502, 504]);

export interface HealthResponse {
  endpoint: string;
  statusCode: number;
  checkedAt: string;
  payload: unknown;
}

export class HealthEndpointError extends Error {
  readonly statusCode: number;
  readonly payload: unknown;

  constructor(statusCode: number, payload: unknown) {
    super(`Endpoint returned HTTP ${statusCode}`);
    this.name = "HealthEndpointError";
    this.statusCode = statusCode;
    this.payload = payload;
  }
}

export class UnexpectedHealthStatusError extends Error {
  readonly statusCode: number;
  readonly payload: unknown;

  constructor(expectedStatus: HealthStatus, statusCode: number, payload: unknown) {
    super(
      `Endpoint returned HTTP ${statusCode} without the expected "${expectedStatus}" status`
    );
    this.name = "UnexpectedHealthStatusError";
    this.statusCode = statusCode;
    this.payload = payload;
  }
}

function hasStatus(payload: unknown, expectedStatus: HealthStatus): boolean {
  return (
    typeof payload === "object" &&
    payload !== null &&
    "status" in payload &&
    payload.status === expectedStatus
  );
}

function parseResponseBody(body: string): unknown {
  if (body.length === 0) {
    return null;
  }

  try {
    return JSON.parse(body) as unknown;
  } catch {
    return body;
  }
}

export async function fetchHealth(
  endpoint: string,
  signal: AbortSignal,
  expectedStatus: HealthStatus,
  timeoutMs: number = HEALTH_REQUEST_TIMEOUT_MS
): Promise<HealthResponse> {
  const response = await fetch(endpoint, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]),
    headers: {
      Accept: "application/json",
    },
  });
  const payload = parseResponseBody(await response.text());

  if (!response.ok) {
    throw new HealthEndpointError(response.status, payload);
  }

  // A 2xx answer only counts when it carries the backend's documented state.
  if (!hasStatus(payload, expectedStatus)) {
    throw new UnexpectedHealthStatusError(expectedStatus, response.status, payload);
  }

  return {
    endpoint,
    statusCode: response.status,
    checkedAt: new Date().toISOString(),
    payload,
  };
}

export function describeHealthError(error: Error): string {
  if (error.name === "TimeoutError") {
    return `The endpoint did not answer within ${HEALTH_REQUEST_TIMEOUT_MS / 1_000} seconds.`;
  }

  if (error instanceof HealthEndpointError) {
    return GATEWAY_STATUS_CODES.has(error.statusCode)
      ? `The API proxy could not reach the backend (HTTP ${error.statusCode}).`
      : `The backend responded with HTTP ${error.statusCode}.`;
  }

  if (error.name === "TypeError") {
    return "The endpoint could not be reached through the API proxy.";
  }

  return error.message;
}
