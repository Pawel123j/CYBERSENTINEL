import type { UseQueryResult } from "@tanstack/react-query";

import { describeEventsError, type DeviceEvent, type Severity } from "./api/events";

const severityStyles: Record<Severity, string> = {
  info: "border-slate-500/30 bg-slate-500/10 text-slate-300",
  low: "border-cyan-400/25 bg-cyan-400/10 text-cyan-200",
  medium: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  high: "border-orange-400/30 bg-orange-400/10 text-orange-200",
  critical: "border-rose-400/30 bg-rose-400/10 text-rose-200",
};

const dateTimeFormatter = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "medium",
});

function formatTime(value: string): string {
  return dateTimeFormatter.format(new Date(value));
}

function EventRow({ event }: { event: DeviceEvent }) {
  return (
    <li
      className="grid gap-3 border-t border-white/[0.06] py-4 first:border-t-0 sm:grid-cols-[11rem_minmax(0,1fr)_auto] sm:items-start sm:gap-6"
      data-event-id={event.event_id}
    >
      <div className="text-xs leading-5 text-slate-500">
        <time dateTime={event.occurred_at}>{formatTime(event.occurred_at)}</time>
        <p className="font-mono text-[0.68rem] text-slate-600">{event.event_type}</p>
      </div>
      <div className="min-w-0">
        <p className="text-sm font-medium text-slate-100">
          {event.hostname}
          <span className="ml-2 font-mono text-[0.68rem] tracking-[0.12em] text-slate-500 uppercase">
            {event.platform}
          </span>
        </p>
        <p className="mt-1 text-sm leading-6 break-words text-slate-400">{event.message}</p>
        {event.username || event.source_ip ? (
          <p className="mt-1 font-mono text-[0.68rem] text-slate-500">
            {event.username ? `user ${event.username}` : null}
            {event.username && event.source_ip ? " · " : null}
            {event.source_ip ? `from ${event.source_ip}` : null}
          </p>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-2 sm:justify-end">
        {event.synthetic ? (
          <span className="rounded-full border border-violet-300/25 bg-violet-300/10 px-2.5 py-1 text-[0.68rem] font-semibold tracking-[0.08em] text-violet-200 uppercase">
            Synthetic
          </span>
        ) : null}
        <span
          className={`rounded-full border px-2.5 py-1 text-[0.68rem] font-semibold tracking-[0.08em] uppercase ${severityStyles[event.severity]}`}
        >
          {event.severity}
        </span>
      </div>
    </li>
  );
}

export function EventsPanel({ query }: { query: UseQueryResult<DeviceEvent[], Error> }) {
  return (
    <section
      aria-labelledby="events-heading"
      className="mt-6 rounded-2xl border border-white/[0.08] bg-slate-950/55 p-5 shadow-2xl shadow-black/20 backdrop-blur-xl sm:p-6"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <p className="font-mono text-[0.68rem] tracking-[0.18em] text-cyan-200/60 uppercase">
            /api/events
          </p>
          <h2 id="events-heading" className="mt-2 text-lg font-semibold tracking-tight text-white">
            Recent device events
          </h2>
        </div>
        <p className="text-xs text-slate-500">
          Stored in PostgreSQL · newest received first
          {query.isFetching && !query.isPending ? " · refreshing" : ""}
        </p>
      </div>

      <div className="mt-5" aria-live="polite">
        {query.isPending ? (
          <p className="text-sm text-slate-300">Loading stored events…</p>
        ) : null}

        {query.isError ? (
          <p className="text-sm font-medium text-rose-200">{describeEventsError(query.error)}</p>
        ) : null}

        {query.isSuccess && query.data.length === 0 ? (
          <p className="text-sm leading-6 text-slate-400">
            No events have been received yet. Send a synthetic one with{" "}
            <code className="text-cyan-200/80">python scripts/send_synthetic_event.py</code>{" "}
            or run the full scenario with{" "}
            <code className="text-cyan-200/80">python scripts/run_demo.py</code>.
          </p>
        ) : null}

        {query.isSuccess && query.data.length > 0 ? (
          <ol aria-label="Device events">
            {query.data.map((event) => (
              <EventRow key={event.id} event={event} />
            ))}
          </ol>
        ) : null}
      </div>
    </section>
  );
}
