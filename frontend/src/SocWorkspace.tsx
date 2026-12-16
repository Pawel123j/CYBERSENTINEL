import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import {
  ALERT_STATUSES,
  ALERT_TRANSITIONS,
  fetchAlerts,
  updateAlertStatus,
  type Alert,
  type AlertStatus,
} from "./api/alerts";
import { canTriage, type Session } from "./api/auth";
import { describeApiError } from "./api/client";
import type { Severity } from "./api/events";
import {
  addIncidentNote,
  createIncident,
  fetchIncident,
  fetchIncidents,
  nextStatuses,
  updateIncidentStatus,
  type IncidentDetail,
  type IncidentStatus,
} from "./api/incidents";

const REFRESH_INTERVAL_MS = 15_000;

const severityStyles: Record<Severity, string> = {
  info: "border-slate-500/30 bg-slate-500/10 text-slate-300",
  low: "border-cyan-400/25 bg-cyan-400/10 text-cyan-200",
  medium: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  high: "border-orange-400/30 bg-orange-400/10 text-orange-200",
  critical: "border-rose-400/30 bg-rose-400/10 text-rose-200",
};

const statusLabels: Record<AlertStatus | IncidentStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
  false_positive: "False positive",
  investigating: "Investigating",
  contained: "Contained",
  closed: "Closed",
};

const actionLabels: Record<AlertStatus, string> = {
  open: "Reopen",
  acknowledged: "Acknowledge",
  resolved: "Resolve",
  false_positive: "False positive",
};

const dateTimeFormatter = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "medium",
});

const panelClass =
  "mt-6 rounded-2xl border border-white/[0.08] bg-slate-950/55 p-5 shadow-2xl shadow-black/20 backdrop-blur-xl sm:p-6";
const buttonClass =
  "rounded-lg border border-cyan-300/20 bg-cyan-300/[0.07] px-3 py-1.5 text-xs font-semibold text-cyan-100 transition hover:border-cyan-300/40 focus-visible:ring-2 focus-visible:ring-cyan-300/60 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50";
const inputClass =
  "rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600";

function Badge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`rounded-full border px-2.5 py-1 text-[0.68rem] font-semibold tracking-[0.08em] uppercase ${severityStyles[severity]}`}
    >
      {severity}
    </span>
  );
}

function PanelHeading({ id, endpoint, title }: { id: string; endpoint: string; title: string }) {
  return (
    <div>
      <p className="font-mono text-[0.68rem] tracking-[0.18em] text-cyan-200/60 uppercase">
        {endpoint}
      </p>
      <h2 id={id} className="mt-2 text-lg font-semibold tracking-tight text-white">
        {title}
      </h2>
    </div>
  );
}

function AlertRow({
  alert,
  session,
  selected,
  onToggle,
}: {
  alert: Alert;
  session: Session;
  selected: boolean;
  onToggle: () => void;
}) {
  const queryClient = useQueryClient();
  const transition = useMutation({
    mutationFn: (status: AlertStatus) => updateAlertStatus(session.token, alert.id, status),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["alerts"] }),
  });
  const triage = canTriage(session);

  return (
    <li
      className="grid gap-3 border-t border-white/[0.06] py-4 first:border-t-0 lg:grid-cols-[auto_minmax(0,1fr)_auto] lg:items-start lg:gap-5"
      data-alert-rule={alert.rule_id}
    >
      <div className="flex items-center gap-3">
        {triage ? (
          <input
            type="checkbox"
            aria-label={`Select ${alert.rule_id} on ${alert.hostname}`}
            checked={selected}
            disabled={alert.incident_id !== null}
            onChange={onToggle}
          />
        ) : null}
        <span
          className="grid h-11 w-11 place-items-center rounded-xl border border-white/10 font-mono text-sm font-bold text-white"
          title="Risk score (0-100)"
        >
          {alert.risk_score}
        </span>
      </div>
      <div className="min-w-0">
        <p className="text-sm font-medium text-slate-100">
          {alert.title}
          <span className="ml-2 font-mono text-[0.68rem] text-slate-500">{alert.rule_id}</span>
        </p>
        <p className="mt-1 text-sm leading-6 break-words text-slate-400">{alert.description}</p>
        <p className="mt-1 font-mono text-[0.68rem] text-slate-500">
          {alert.hostname} · {alert.event_count} events · ATT&amp;CK {alert.mitre_technique}{" "}
          {alert.mitre_name} · last {dateTimeFormatter.format(new Date(alert.last_seen_at))}
          {alert.incident_id ? " · in an incident" : ""}
        </p>
        {transition.isError ? (
          <p className="mt-1 text-xs text-rose-200">{describeApiError(transition.error)}</p>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-2 lg:justify-end">
        {alert.synthetic ? (
          <span className="rounded-full border border-violet-300/25 bg-violet-300/10 px-2.5 py-1 text-[0.68rem] font-semibold tracking-[0.08em] text-violet-200 uppercase">
            Synthetic
          </span>
        ) : null}
        <Badge severity={alert.severity} />
        <span className="text-xs text-slate-300">{statusLabels[alert.status]}</span>
        {triage
          ? ALERT_TRANSITIONS[alert.status].map((target) => (
              <button
                key={target}
                type="button"
                className={buttonClass}
                disabled={transition.isPending}
                onClick={() => transition.mutate(target)}
              >
                {actionLabels[target]}
              </button>
            ))
          : null}
      </div>
    </li>
  );
}

export function AlertsPanel({
  session,
  onIncidentCreated,
}: {
  session: Session;
  onIncidentCreated: (id: string) => void;
}) {
  const [filter, setFilter] = useState<AlertStatus | "all">("open");
  const [selected, setSelected] = useState<string[]>([]);
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["alerts", filter],
    queryFn: ({ signal }) => fetchAlerts(signal, session.token, filter),
    refetchInterval: REFRESH_INTERVAL_MS,
  });
  const create = useMutation({
    mutationFn: (title: string) => createIncident(session.token, title, selected),
    onSuccess: (incident) => {
      setSelected([]);
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      onIncidentCreated(incident.id);
    },
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const title = new FormData(event.currentTarget).get("title");
    if (typeof title === "string" && title.trim().length >= 3) create.mutate(title.trim());
  };

  return (
    <section aria-labelledby="alerts-heading" className={panelClass}>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <PanelHeading id="alerts-heading" endpoint="/api/alerts" title="Alert queue" />
        <label className="flex items-center gap-2 text-xs text-slate-400">
          Status
          <select
            className={inputClass}
            value={filter}
            onChange={(event) => setFilter(event.target.value as AlertStatus | "all")}
          >
            <option value="all">All</option>
            {ALERT_STATUSES.map((status) => (
              <option key={status} value={status}>
                {statusLabels[status]}
              </option>
            ))}
          </select>
        </label>
      </div>

      {canTriage(session) && selected.length > 0 ? (
        <form className="mt-4 flex flex-wrap items-center gap-3" onSubmit={submit}>
          <input
            name="title"
            className={`${inputClass} min-w-64 flex-1`}
            placeholder={`Incident title for ${selected.length} selected alert(s)`}
            minLength={3}
            maxLength={200}
            required
          />
          <button type="submit" className={buttonClass} disabled={create.isPending}>
            Open incident
          </button>
          {create.isError ? (
            <p className="text-xs text-rose-200">{describeApiError(create.error)}</p>
          ) : null}
        </form>
      ) : null}

      <div className="mt-5" aria-live="polite">
        {query.isPending ? <p className="text-sm text-slate-300">Loading alerts…</p> : null}
        {query.isError ? (
          <p className="text-sm font-medium text-rose-200">{describeApiError(query.error)}</p>
        ) : null}
        {query.isSuccess && query.data.length === 0 ? (
          <p className="text-sm text-slate-400">
            No alerts with this status. Detection rules raise alerts as matching events arrive.
          </p>
        ) : null}
        {query.isSuccess && query.data.length > 0 ? (
          <ol aria-label="Alerts">
            {query.data.map((alert) => (
              <AlertRow
                key={alert.id}
                alert={alert}
                session={session}
                selected={selected.includes(alert.id)}
                onToggle={() =>
                  setSelected((current) =>
                    current.includes(alert.id)
                      ? current.filter((id) => id !== alert.id)
                      : [...current, alert.id]
                  )
                }
              />
            ))}
          </ol>
        ) : null}
      </div>
    </section>
  );
}

function IncidentDetailView({ incident, session }: { incident: IncidentDetail; session: Session }) {
  const queryClient = useQueryClient();
  const [target, setTarget] = useState<IncidentStatus | "">("");
  const refresh = (updated: IncidentDetail) => {
    queryClient.setQueryData(["incident", updated.id], updated);
    void queryClient.invalidateQueries({ queryKey: ["incidents"] });
    void queryClient.invalidateQueries({ queryKey: ["alerts"] });
  };
  const note = useMutation({
    mutationFn: (body: string) => addIncidentNote(session.token, incident.id, body),
    onSuccess: refresh,
  });
  const advance = useMutation({
    mutationFn: ({ status, text }: { status: IncidentStatus; text: string }) =>
      updateIncidentStatus(session.token, incident.id, status, text),
    onSuccess: (updated) => {
      setTarget("");
      refresh(updated);
    },
  });
  const editable = canTriage(session) && incident.status !== "closed";

  return (
    <div className="mt-5 rounded-xl border border-white/[0.07] bg-black/15 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="text-base font-semibold text-white">{incident.title}</h3>
        <Badge severity={incident.severity} />
        <span className="text-xs text-slate-300">{statusLabels[incident.status]}</span>
      </div>
      <p className="mt-1 text-xs text-slate-500">
        Opened by {incident.created_by} · {incident.alerts.length} linked alerts
      </p>

      <ul className="mt-3 space-y-1 text-xs text-slate-400" aria-label="Linked alerts">
        {incident.alerts.map((alert) => (
          <li key={alert.id}>
            {alert.rule_id} {alert.title} · {alert.hostname} · {statusLabels[alert.status]}
          </li>
        ))}
      </ul>

      <ol className="mt-4 space-y-2 border-l border-cyan-300/20 pl-4" aria-label="Timeline">
        {incident.timeline.map((entry) => (
          <li key={entry.id} className="text-sm">
            <p className="font-mono text-[0.68rem] text-slate-500">
              {dateTimeFormatter.format(new Date(entry.created_at))} · {entry.author} ·{" "}
              {entry.kind.replace("_", " ")}
            </p>
            <p className="break-words text-slate-300">{entry.body}</p>
          </li>
        ))}
      </ol>

      {editable ? (
        <div className="mt-4 grid gap-3">
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              const form = event.currentTarget;
              const body = new FormData(form).get("note");
              if (typeof body === "string" && body.trim()) {
                note.mutate(body.trim(), { onSuccess: () => form.reset() });
              }
            }}
          >
            <input
              name="note"
              className={`${inputClass} min-w-64 flex-1`}
              placeholder="Add an investigation note"
              maxLength={2000}
              required
            />
            <button type="submit" className={buttonClass} disabled={note.isPending}>
              Add note
            </button>
          </form>
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              const text = new FormData(event.currentTarget).get("resolution");
              if (target) {
                advance.mutate({ status: target, text: typeof text === "string" ? text.trim() : "" });
              }
            }}
          >
            <select
              aria-label="Next status"
              className={inputClass}
              value={target}
              onChange={(event) => setTarget(event.target.value as IncidentStatus | "")}
              required
            >
              <option value="">Move to…</option>
              {nextStatuses(incident.status).map((status) => (
                <option key={status} value={status}>
                  {statusLabels[status]}
                </option>
              ))}
            </select>
            <input
              name="resolution"
              className={`${inputClass} min-w-64 flex-1`}
              placeholder={target === "closed" ? "Resolution note (required)" : "Optional note"}
              maxLength={2000}
              required={target === "closed"}
            />
            <button type="submit" className={buttonClass} disabled={advance.isPending}>
              Update status
            </button>
          </form>
          {note.isError || advance.isError ? (
            <p className="text-xs text-rose-200">
              {describeApiError((note.error ?? advance.error) as Error)}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function IncidentsPanel({
  session,
  selectedId,
  onSelect,
}: {
  session: Session;
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const list = useQuery({
    queryKey: ["incidents"],
    queryFn: ({ signal }) => fetchIncidents(signal, session.token),
    refetchInterval: REFRESH_INTERVAL_MS,
  });
  const detail = useQuery({
    enabled: selectedId !== null,
    queryKey: ["incident", selectedId],
    queryFn: ({ signal }) => fetchIncident(signal, session.token, selectedId ?? ""),
  });

  return (
    <section aria-labelledby="incidents-heading" className={panelClass}>
      <PanelHeading id="incidents-heading" endpoint="/api/incidents" title="Incidents" />
      <div className="mt-5" aria-live="polite">
        {list.isPending ? <p className="text-sm text-slate-300">Loading incidents…</p> : null}
        {list.isError ? (
          <p className="text-sm font-medium text-rose-200">{describeApiError(list.error)}</p>
        ) : null}
        {list.isSuccess && list.data.length === 0 ? (
          <p className="text-sm text-slate-400">
            No incidents yet. Select alerts in the queue to open one.
          </p>
        ) : null}
        {list.isSuccess && list.data.length > 0 ? (
          <ul className="grid gap-2" aria-label="Incident list">
            {list.data.map((incident) => (
              <li key={incident.id}>
                <button
                  type="button"
                  onClick={() => onSelect(incident.id)}
                  aria-current={incident.id === selectedId}
                  className="flex w-full flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.06] px-3 py-2 text-left text-sm text-slate-200 hover:border-cyan-300/30 aria-[current=true]:border-cyan-300/40"
                >
                  <span className="min-w-0 break-words">{incident.title}</span>
                  <span className="flex items-center gap-2 text-xs text-slate-400">
                    <Badge severity={incident.severity} />
                    {statusLabels[incident.status]} · {incident.alert_count} alerts
                  </span>
                </button>
              </li>
            ))}
          </ul>
        ) : null}
        {detail.isError ? (
          <p className="mt-3 text-sm text-rose-200">{describeApiError(detail.error)}</p>
        ) : null}
        {detail.isSuccess ? <IncidentDetailView incident={detail.data} session={session} /> : null}
      </div>
    </section>
  );
}
