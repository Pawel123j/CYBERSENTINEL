/** Shared JSON request helper for the authenticated SOC endpoints. */

export const API_REQUEST_TIMEOUT_MS = 5_000;

export class ApiError extends Error {
  readonly statusCode: number;
  readonly detail: string | null;

  constructor(statusCode: number, detail: string | null) {
    super(detail ?? `The API responded with HTTP ${statusCode}.`);
    this.name = "ApiError";
    this.statusCode = statusCode;
    this.detail = detail;
  }
}

export class InvalidPayloadError extends Error {
  constructor(what: string) {
    super(`The API returned ${what} the dashboard does not understand.`);
    this.name = "InvalidPayloadError";
  }
}

interface RequestOptions {
  method?: "GET" | "POST" | "PATCH";
  token?: string;
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
}

function detailOf(payload: unknown): string | null {
  if (typeof payload === "object" && payload !== null && "detail" in payload) {
    const { detail } = payload;
    if (typeof detail === "string") return detail;
  }
  return null;
}

/** Perform one request; resolve with the parsed JSON body or null for 204. */
export async function apiRequest(path: string, options: RequestOptions = {}): Promise<unknown> {
  const signals = [AbortSignal.timeout(options.timeoutMs ?? API_REQUEST_TIMEOUT_MS)];
  if (options.signal) signals.push(options.signal);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";

  const response = await fetch(path, {
    method: options.method ?? "GET",
    signal: AbortSignal.any(signals),
    cache: "no-store",
    redirect: "error",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });

  let payload: unknown = null;
  if (response.status !== 204) {
    try {
      payload = await response.json();
    } catch {
      if (response.ok) throw new InvalidPayloadError("a response");
    }
  }
  if (!response.ok) {
    throw new ApiError(response.status, detailOf(payload));
  }
  return payload;
}

/** Human-readable explanation for any failed API call. */
export function describeApiError(error: Error): string {
  if (error.name === "ApiError") {
    const { statusCode, detail } = error as ApiError;
    if (statusCode === 401) return "Your session has ended. Sign in again.";
    if (statusCode === 403) return detail ?? "Your role does not allow this action.";
    if (statusCode === 503) return "The event store is unavailable. Check PostgreSQL.";
    return detail ?? error.message;
  }
  if (error.name === "TimeoutError") {
    return `The API did not answer within ${API_REQUEST_TIMEOUT_MS / 1_000} seconds.`;
  }
  if (error.name === "TypeError") return "The API could not be reached through the proxy.";
  return error.message;
}

export function isString(value: unknown): value is string {
  return typeof value === "string";
}

export function isTimestamp(value: unknown): value is string {
  return isString(value) && !Number.isNaN(Date.parse(value));
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
