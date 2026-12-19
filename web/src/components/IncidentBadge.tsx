import type { Incident, Verdict } from "../api";

type Tone = "ok" | "warn" | "bad" | "unknown";

// verdictTone maps a verdict status to a color tone.
export function verdictTone(status: string | undefined): Tone {
  switch ((status ?? "").toLowerCase()) {
    case "healthy":
    case "ok":
    case "recovered":
      return "ok";
    case "degraded":
    case "suspect":
      return "warn";
    case "broken":
    case "down":
      return "bad";
    default:
      return "unknown";
  }
}

// incidentTone maps an incident row to a color tone.
export function incidentTone(inc: Incident): Tone {
  if (inc.coverage_gap || inc.verdict?.coverage_gap || inc.verdict?.status === "unknown") return "unknown";
  if (inc.phase === "open") {
    return inc.kind === "degradation" ? "warn" : "bad";
  }
  if (inc.verdict && inc.verdict.status) return verdictTone(inc.verdict.status);
  return inc.kind === "degradation" ? "warn" : "bad";
}

export function incidentLabel(inc: Incident): string {
  if (inc.phase === "open") return inc.kind === "degradation" ? "Degraded" : "Broken now";
  if (inc.kind === "degradation") return "Degraded";
  return "Outage";
}

export default function IncidentBadge({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return (
    <span className={`badge ${tone}`}>
      <span className="dot" />
      {children}
    </span>
  );
}

export function IncidentRow({ inc }: { inc: Incident }) {
  const tone = incidentTone(inc);
  const sentence = inc.verdict?.verdict || `${inc.layer} incident (${inc.phase})`;
  return (
    <a className="inc-row" href={`#/incident/${encodeURIComponent(inc.id)}`}>
      <span className="inc-when">
        {new Date(inc.started_at).toLocaleString(undefined, {
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
        })}
      </span>
      <IncidentBadge tone={tone}>{inc.layer || "network"}</IncidentBadge>
      <span className="muted small">
        {inc.kind || "outage"}
        {inc.phase === "open" ? " · open" : ""}
      </span>
      <span className="inc-sentence">{sentence}</span>
      <span className="inc-dur">{inc.phase === "open" ? "now" : duration(inc)}</span>
    </a>
  );
}

function duration(inc: Incident): string {
  const end = inc.ended_at || inc.closed_at;
  if (!end) return "—";
  const s = Math.max(0, Math.round((new Date(end).getTime() - new Date(inc.started_at).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export type { Verdict };
