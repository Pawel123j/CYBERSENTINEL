import { isAlert, type Alert } from "./alerts.ts";
import { apiRequest, InvalidPayloadError, isRecord, isString, isTimestamp } from "./client.ts";
import { SEVERITIES, type Severity } from "./events.ts";

export const INCIDENT_STATUSES = ["open", "investigating", "contained", "closed"] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];
const TIMELINE_KINDS = ["created", "note", "status_change", "alert_linked"] as const;

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  created_by: string;
  created_at: string;
  updated_at: string;
  alert_count: number;
}

export interface TimelineEntry {
  id: string;
  kind: (typeof TIMELINE_KINDS)[number];
  body: string;
  author: string;
  created_at: string;
}

export interface IncidentDetail extends Incident {
  alerts: Alert[];
  timeline: TimelineEntry[];
}

/** Statuses an incident may move to next; status only moves forward. */
export function nextStatuses(status: IncidentStatus): IncidentStatus[] {
  return INCIDENT_STATUSES.slice(INCIDENT_STATUSES.indexOf(status) + 1);
}

function isIncident(value: unknown): value is Incident {
  return (
    isRecord(value) &&
    ["id", "title", "created_by"].every((key) => isString(value[key])) &&
    (SEVERITIES as readonly unknown[]).includes(value.severity) &&
    (INCIDENT_STATUSES as readonly unknown[]).includes(value.status) &&
    isTimestamp(value.created_at) &&
    isTimestamp(value.updated_at) &&
    Number.isInteger(value.alert_count)
  );
}

function isTimelineEntry(value: unknown): value is TimelineEntry {
  return (
    isRecord(value) &&
    ["id", "body", "author"].every((key) => isString(value[key])) &&
    (TIMELINE_KINDS as readonly unknown[]).includes(value.kind) &&
    isTimestamp(value.created_at)
  );
}

export function parseIncidentDetail(payload: unknown): IncidentDetail {
  if (
    !isIncident(payload) ||
    !isRecord(payload) ||
    !Array.isArray(payload.alerts) ||
    !payload.alerts.every(isAlert) ||
    !Array.isArray(payload.timeline) ||
    !payload.timeline.every(isTimelineEntry)
  ) {
    throw new InvalidPayloadError("an incident");
  }
  return payload as unknown as IncidentDetail;
}

export function parseIncidents(payload: unknown): Incident[] {
  if (
    !isRecord(payload) ||
    !Array.isArray(payload.incidents) ||
    !payload.incidents.every(isIncident)
  ) {
    throw new InvalidPayloadError("an incident list");
  }
  return payload.incidents;
}

export async function fetchIncidents(signal: AbortSignal, token: string): Promise<Incident[]> {
  return parseIncidents(await apiRequest("/api/incidents?limit=50", { signal, token }));
}

export async function fetchIncident(
  signal: AbortSignal,
  token: string,
  id: string
): Promise<IncidentDetail> {
  return parseIncidentDetail(
    await apiRequest(`/api/incidents/${encodeURIComponent(id)}`, { signal, token })
  );
}

export async function createIncident(
  token: string,
  title: string,
  alertIds: string[]
): Promise<IncidentDetail> {
  return parseIncidentDetail(
    await apiRequest("/api/incidents", {
      method: "POST",
      token,
      body: { title, alert_ids: alertIds },
    })
  );
}

export async function addIncidentNote(
  token: string,
  id: string,
  body: string
): Promise<IncidentDetail> {
  return parseIncidentDetail(
    await apiRequest(`/api/incidents/${encodeURIComponent(id)}/notes`, {
      method: "POST",
      token,
      body: { body },
    })
  );
}

export async function updateIncidentStatus(
  token: string,
  id: string,
  status: IncidentStatus,
  note: string
): Promise<IncidentDetail> {
  return parseIncidentDetail(
    await apiRequest(`/api/incidents/${encodeURIComponent(id)}`, {
      method: "PATCH",
      token,
      body: note ? { status, note } : { status },
    })
  );
}
