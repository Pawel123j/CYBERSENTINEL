import { apiRequest, InvalidPayloadError, isRecord, isString, isTimestamp } from "./client.ts";
import { SEVERITIES, type Severity } from "./events.ts";

export const ALERT_STATUSES = ["open", "acknowledged", "resolved", "false_positive"] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];

/** Mirrors the backend triage rules, so the UI only offers allowed moves. */
export const ALERT_TRANSITIONS: Record<AlertStatus, AlertStatus[]> = {
  open: ["acknowledged", "resolved", "false_positive"],
  acknowledged: ["resolved", "false_positive"],
  resolved: ["open"],
  false_positive: ["open"],
};

export interface Alert {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  risk_score: number;
  mitre_technique: string;
  mitre_name: string;
  hostname: string;
  group_key: string;
  status: AlertStatus;
  event_count: number;
  first_seen_at: string;
  last_seen_at: string;
  incident_id: string | null;
  synthetic: boolean;
}

export function isAlert(value: unknown): value is Alert {
  if (!isRecord(value)) return false;
  return (
    [
      "id",
      "rule_id",
      "title",
      "description",
      "mitre_technique",
      "mitre_name",
      "hostname",
      "group_key",
    ].every((key) => isString(value[key])) &&
    (SEVERITIES as readonly unknown[]).includes(value.severity) &&
    (ALERT_STATUSES as readonly unknown[]).includes(value.status) &&
    Number.isInteger(value.risk_score) &&
    Number.isInteger(value.event_count) &&
    isTimestamp(value.first_seen_at) &&
    isTimestamp(value.last_seen_at) &&
    (value.incident_id === null || isString(value.incident_id)) &&
    typeof value.synthetic === "boolean"
  );
}

export function parseAlerts(payload: unknown): Alert[] {
  if (!isRecord(payload) || !Array.isArray(payload.alerts) || !payload.alerts.every(isAlert)) {
    throw new InvalidPayloadError("an alert list");
  }
  return payload.alerts;
}

export async function fetchAlerts(
  signal: AbortSignal,
  token: string,
  status: AlertStatus | "all" = "all"
): Promise<Alert[]> {
  const query = status === "all" ? "" : `&status=${status}`;
  return parseAlerts(await apiRequest(`/api/alerts?limit=100${query}`, { signal, token }));
}

export async function updateAlertStatus(
  token: string,
  alertId: string,
  status: AlertStatus
): Promise<Alert> {
  const payload = await apiRequest(`/api/alerts/${encodeURIComponent(alertId)}`, {
    method: "PATCH",
    token,
    body: { status },
  });
  if (!isAlert(payload)) throw new InvalidPayloadError("an alert");
  return payload;
}
