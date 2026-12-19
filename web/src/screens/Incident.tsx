import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  UnauthorizedError,
  fmtClock,
  fmtDuration,
  fmtMs,
  fmtTime,
  getIncident,
  getReplay,
  getTimeline,
  type Incident,
  type LayerState,
  type Replay,
  type Timeline,
  type TimelineSeries,
  type Verdict,
} from "../api";
import ExportButtons from "../components/ExportButtons";
import IncidentBadge, { incidentTone } from "../components/IncidentBadge";
import LatencyChart from "../components/LatencyChart";
import Medusa from "../components/Medusa";
import PacketList from "../components/PacketList";

interface Props {
  id: string;
  onUnauthorized: () => void;
}

const LAYER_ORDER = ["link", "address", "gateway", "internet", "dns", "app"];

function stateClass(state: string): string {
  switch (state) {
    case "up":
    case "ok":
    case "healthy":
      return "up";
    case "down":
    case "broken":
      return "down";
    case "degraded":
      return "degraded";
    default:
      return "unknown";
  }
}

function stateLabel(state: string): string {
  if (!state || state === "unknown") return "unknown";
  return state;
}

interface ScrubState {
  at: string;
  replay: Replay;
}

export default function IncidentScreen({ id, onUnauthorized }: Props) {
  const [incident, setIncident] = useState<Incident | null>(null);
  const [replay, setReplay] = useState<Replay | null>(null);
  const [scrub, setScrub] = useState<ScrubState | null>(null);
  const [scrubbing, setScrubbing] = useState(false);
  const [allPackets, setAllPackets] = useState(false);
  const [timeline, setTimeline] = useState<Timeline | null>(null);
  const [timelineNote, setTimelineNote] = useState("");
  const [error, setError] = useState("");
  const [notFound, setNotFound] = useState(false);
  const [loading, setLoading] = useState(true);
  const abortRef = useRef<AbortController | null>(null);

  const handleErr = useCallback(
    (err: unknown, setter: (msg: string) => void) => {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      if (err instanceof ApiError && err.status === 404) {
        setNotFound(true);
        return;
      }
      setter(err instanceof Error ? err.message : String(err));
    },
    [onUnauthorized],
  );

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true);
    setError("");
    setNotFound(false);
    try {
      const env = await getIncident(id, ctrl.signal);
      if (ctrl.signal.aborted) return;
      setIncident(env.incident);
      const rep = await getReplay(id, undefined, false, ctrl.signal);
      if (ctrl.signal.aborted) return;
      setReplay(rep);
      setScrub(null);
      setAllPackets(false);

      // Latency charts: the incident window plus five minutes either side.
      const start = new Date(env.incident.started_at).getTime() - 5 * 60 * 1000;
      const endRow = env.incident.ended_at || env.incident.closed_at;
      const end = (endRow ? new Date(endRow).getTime() : Date.now()) + 5 * 60 * 1000;
      try {
        const tl = await getTimeline(
          new Date(Math.max(start, end - 31 * 24 * 3600 * 1000)),
          new Date(end),
          ctrl.signal,
        );
        if (ctrl.signal.aborted) return;
        setTimeline(tl);
        setTimelineNote("");
      } catch (e) {
        if (ctrl.signal.aborted) return;
        if (e instanceof UnauthorizedError) {
          onUnauthorized();
          return;
        }
        setTimeline(null);
        setTimelineNote(e instanceof Error ? e.message : String(e));
      }
    } catch (err) {
      handleErr(err, setError);
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  }, [id, handleErr, onUnauthorized]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load]);

  const verdict: Verdict | null = incident?.verdict ?? null;

  // Replay scrub window: the span the evidence covers.
  const scrubBounds = useMemo(() => {
    if (!replay || !incident) return null;
    const times: number[] = [new Date(incident.started_at).getTime()];
    for (const s of replay.steps) times.push(new Date(s.at).getTime());
    for (const p of replay.packets) times.push(new Date(p.at).getTime());
    const endRow = incident.ended_at || incident.closed_at;
    if (endRow) times.push(new Date(endRow).getTime());
    const from = times.reduce((a, b) => Math.min(a, b));
    const to = times.reduce((a, b) => Math.max(a, b));
    return { from, to: to > from ? to : from + 1000 };
  }, [replay, incident]);

  const pending = useRef<AbortController | null>(null);
  const [requested, setRequested] = useState<number | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  const scrubTo = useCallback(
    async (iso: string) => {
      pending.current?.abort();
      const request = new AbortController();
      pending.current = request;
      setRequested(Date.parse(iso));
      setScrubbing(true);
      try {
        const rep = await getReplay(id, iso, allPackets, request.signal);
        if (request.signal.aborted) return;
        setScrub({ at: iso, replay: rep });
      } catch (err) {
        if (request.signal.aborted) return;
        if (err instanceof UnauthorizedError) {
          onUnauthorized();
          return;
        }
        // A failed scrub keeps the previous view; surface the reason inline.
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!request.signal.aborted) {
          setRequested(null);
          setScrubbing(false);
        }
      }
    },
    [id, allPackets, onUnauthorized],
  );

  const showAllPackets = useCallback(async () => {
    setScrubbing(true);
    try {
      const at = scrub?.at;
      const rep = await getReplay(id, at, true);
      setAllPackets(true);
      if (at) setScrub({ at, replay: rep });
      else setReplay(rep);
    } catch (err) {
      handleErr(err, setError);
    } finally {
      setScrubbing(false);
    }
  }, [id, scrub, handleErr]);

  if (notFound) {
    return (
      <div className="card">
        <h2>Incident not found</h2>
        <p>
          There is no incident with the id <code>{id}</code> in this database.
        </p>
        <a className="btn" href="#/timeline">
          ← Back to timeline
        </a>
      </div>
    );
  }
  if (loading && !incident) return <div className="loading">Loading the incident…</div>;
  if (error && !incident) {
    return (
      <div className="error-box">
        Could not load the incident: {error}
        <div style={{ marginTop: 10 }}>
          <button className="btn small" onClick={() => void load()}>
            Retry
          </button>
        </div>
      </div>
    );
  }
  if (!incident) return <div className="empty">No incident.</div>;

  const view = scrub?.replay ?? replay;
  const statesAt = view?.states_at || scrub?.at;
  const states: LayerState[] = view?.states ?? [];
  const stateByLayer = new Map(states.map((s) => [s.layer, s]));
  const steps = view?.steps ?? [];
  const packets = view?.packets ?? [];
  const endRow = incident.ended_at || incident.closed_at;
  const tone = incidentTone(incident);
  const charts: { layer: string; series: TimelineSeries[] }[] = [];
  for (const l of timeline?.layers ?? []) {
    if (l.series.some((s) => s.points.length > 0)) charts.push({ layer: l.layer, series: l.series });
  }
  charts.sort((a, b) => LAYER_ORDER.indexOf(a.layer) - LAYER_ORDER.indexOf(b.layer));

  // Layer states at the selected scrub moment; when scrubbing is in flight the
  // last returned states stay visible with a subtle busy note.
  const atLabel = statesAt || endRow || incident.started_at;

  return (
    <div>
      <div className="page-head">
        <div>
          <div className="small" style={{ marginBottom: 6 }}>
            <a href="#/timeline">← Timeline</a>
          </div>
          <h1>Incident</h1>
          <p>
            <code>{incident.id}</code> · started {fmtTime(incident.started_at)}
            {endRow ? ` · ended ${fmtTime(endRow)}` : " · still open"}
            {verdict?.duration_s !== undefined ? ` · ${fmtDuration(verdict.duration_s)}` : ""}
          </p>
        </div>
        <ExportButtons incidentID={incident.id} />
      </div>

      {error && (
        <div className="error-box">
          {error}
          <div style={{ marginTop: 10 }}>
            <button className="btn small" onClick={() => setError("")}>
              Dismiss
            </button>
          </div>
        </div>
      )}

      <section className="signal preserved">
        <div className={`verdict-hero ${tone}`}>
          <div className="verdict-kicker">
            Verdict{incident.phase === "open" ? " · still open" : ""}
            {verdict?.status ? ` · ${verdict.status}` : ""}
          </div>
          <p className="verdict-sentence">{verdict?.verdict || "No verdict was recorded for this incident."}</p>
          <div className="verdict-meta">
            {verdict?.broken_layer && (
              <span>
                Broken layer:{" "}
                <strong style={{ color: "var(--text)", textTransform: "capitalize" }}>{verdict.broken_layer}</strong>
              </span>
            )}
            {verdict?.confidence && (
              <span>
                Confidence: <strong style={{ color: "var(--text)" }}>{verdict.confidence}</strong>
              </span>
            )}
            <IncidentBadge tone={tone}>{incident.kind === "degradation" ? "degradation" : "outage"}</IncidentBadge>
            {incident.drops > 1 && <span>{incident.drops} drops in this incident</span>}
          </div>
          {(incident.coverage_gap || verdict?.coverage_gap) && (
            <div className="notice" style={{ marginTop: 14, marginBottom: 0 }}>
              A coverage gap overlaps this incident: LastGasp was not watching for part of the window, so the verdict
              may be incomplete.
              {verdict?.reason ? ` ${verdict.reason}` : ""}
            </div>
          )}
          {verdict?.next_step && (
            <div className="action">
              <b>Next step</b>
              {verdict.next_step}
            </div>
          )}
        </div>
        <Medusa active={!!view} frozen states={LAYER_ORDER.map((name) => stateByLayer.get(name)?.state || "unknown")} />
      </section>

      <section className="card" style={{ marginTop: 18 }}>
        <h2>
          Replay · layers at {fmtTime(atLabel)}
          {scrubbing ? " (loading…)" : ""}
        </h2>
        <div className="ladder-mini">
          {LAYER_ORDER.map((layer) => {
            const st = stateByLayer.get(layer);
            const cls = stateClass(st?.state || "unknown");
            return (
              <div className={`mini ${cls}`} key={layer} title={st?.detail || ""}>
                <div className="mini-name">{layer}</div>
                <div className="mini-state">{stateLabel(st?.state || "unknown")}</div>
              </div>
            );
          })}
        </div>
        {scrubBounds && steps.length > 0 && (
          <div className="scrub" style={{ marginTop: 16 }}>
            <input
              type="range"
              min={scrubBounds.from}
              max={scrubBounds.to}
              step={Math.max(1, Math.round((scrubBounds.to - scrubBounds.from) / 1000))}
              value={requested ?? Date.parse(atLabel)}
              key={`${id}:${scrubBounds.from}:${scrubBounds.to}`}
              disabled={scrubbing && requested === null}
              aria-label="Scrub replay time"
              onChange={(e) => {
                const at = new Date(Number(e.target.value));
                void scrubTo(at.toISOString());
              }}
            />
            <div className="scrub-meta">
              <span>{fmtTime(new Date(scrubBounds.from).toISOString())}</span>
              <span>{scrubbing ? "loading…" : "drag to scrub through the evidence"}</span>
              <span>{fmtTime(new Date(scrubBounds.to).toISOString())}</span>
            </div>
          </div>
        )}
      </section>

      <div className="grid-2" style={{ marginTop: 18 }}>
        <section className="card">
          <h2>Why</h2>
          {verdict?.evidence && verdict.evidence.length > 0 ? (
            <div className="evidence-list" tabIndex={0}>
              {verdict.evidence.map((ev, i) => (
                <div className="ev-item" key={i}>
                  <div className="ev-head">
                    <span className="ev-layer">{ev.layer || "—"}</span>
                    <span className="mono">{ev.kind || ""}</span>
                    <span>{fmtTime(ev.at)}</span>
                  </div>
                  <div className="ev-detail">{ev.detail}</div>
                  {ev.ref && <div className="ev-ref">ref: {ev.ref}</div>}
                </div>
              ))}
            </div>
          ) : (
            <div className="empty">No evidence items were recorded in the verdict.</div>
          )}
        </section>

        <div>
          <section className="card">
            <h2>Ruled out</h2>
            {verdict?.ruled_out && verdict.ruled_out.length > 0 ? (
              <div className="ruled-out">
                {verdict.ruled_out.map((l) => (
                  <span className="chip ok" key={l}>
                    ✓ {l}
                  </span>
                ))}
              </div>
            ) : (
              <div className="muted small">No layer was ruled out by the recorded evidence.</div>
            )}
          </section>

          <section className="card">
            <h2>Window</h2>
            <dl className="kv">
              <dt>Started</dt>
              <dd>{fmtTime(incident.started_at)}</dd>
              <dt>Ended</dt>
              <dd>{endRow ? fmtTime(endRow) : "still open"}</dd>
              <dt>Evidence window</dt>
              <dd>
                {fmtTime(incident.window_from)} → {fmtTime(incident.window_to)}
              </dd>
              <dt>Phase</dt>
              <dd>
                {incident.phase}
                {incident.close_reason ? ` (${incident.close_reason})` : ""}
              </dd>
              {incident.network && (
                <>
                  <dt>Network</dt>
                  <dd className="mono">{incident.network}</dd>
                </>
              )}
              <dt>Drops</dt>
              <dd>{incident.drops}</dd>
            </dl>
          </section>
        </div>
      </div>

      <div className="grid-2" style={{ marginTop: 18 }}>
        <section className="card">
          <h2>Evidence timeline · {steps.length} steps</h2>
          {steps.length === 0 ? (
            <div className="empty">No events were recorded for this incident.</div>
          ) : (
            <div className="steps" tabIndex={0}>
              {steps.map((s, i) => (
                <div
                  className="step"
                  key={i}
                  aria-current={
                    Date.parse(s.at) <= Date.parse(atLabel) &&
                    (!steps[i + 1] || Date.parse(steps[i + 1].at) > Date.parse(atLabel))
                      ? "step"
                      : undefined
                  }
                >
                  <span className="step-at">{fmtClock(s.at)}</span>
                  <span className="step-layer">{s.layer}</span>
                  <span className="step-kind">{s.kind}</span>
                  <span className="step-detail">{s.detail || "—"}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card">
          <h2>Probe latency around the incident</h2>
          {timelineNote && <div className="notice">Timeline unavailable: {timelineNote}</div>}
          {charts.length === 0 ? (
            <div className="empty">{timelineNote ? "No chart data." : "No probe samples fall in this window."}</div>
          ) : (
            <div className="chart-grid">
              {charts.map((c) =>
                c.series.map((s) => {
                  const pts = s.points;
                  const failed = pts.reduce((n, p) => n + (p.total - p.ok), 0);
                  const total = pts.reduce((n, p) => n + p.total, 0);
                  const best = pts.reduce(
                    (m, p) => (p.ok > 0 && (m === null || p.median_ms < m) ? p.median_ms : m),
                    null as number | null,
                  );
                  return (
                    <LatencyChart
                      key={`${c.layer}:${s.role}:${s.target}:${s.proto}`}
                      title={`${c.layer} · ${s.role}`}
                      subtitle={`${s.target || "—"} · ${s.proto} · ${fmtMs(best)} median best · ${failed}/${total} lost`}
                      selected={Date.parse(atLabel)}
                      series={s}
                    />
                  );
                }),
              )}
            </div>
          )}
        </section>
      </div>

      <section className="card" style={{ marginTop: 18 }}>
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>
            Packets · {packets.length}
            {view?.packets_truncated ? "+" : ""}
          </h2>
          <div className="row">
            {view && !view.has_capture && <span className="chip unknown">no capture</span>}
            {view && view.has_capture && !allPackets && (
              <button className="btn small" disabled={scrubbing} onClick={() => void showAllPackets()}>
                Show all captured packets
              </button>
            )}
            {allPackets && (
              <span className="chip ok">{view?.packets_truncated ? "API limit reached" : "all captured packets"}</span>
            )}
          </div>
        </div>
        {view?.notes && view.notes.length > 0 && (
          <ul className="notes">
            {view.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        )}
        {view && !view.has_capture ? (
          <div className="empty">Capture unavailable. Check the evidence notes above.</div>
        ) : (
          <PacketList
            key={atLabel + String(allPackets)}
            selected={Date.parse(atLabel)}
            packets={packets}
            truncated={view?.packets_truncated}
          />
        )}
        <p className="muted small" style={{ marginBottom: 0 }}>
          Packets are shown as one-line summaries here; the bundle contains the full pcapng file, which opens in
          Wireshark.
        </p>
      </section>

      <section className="card" style={{ marginTop: 18 }}>
        <h2>Share this incident</h2>
        <ExportButtons incidentID={incident.id} />
        <p className="muted small" style={{ marginBottom: 0 }}>
          The bundle is a single <code>.gasp</code> file with the verdict, the timeline, the packets and a
          self-contained report. It opens offline with <code>lastgasp open &lt;file&gt;</code>. Use the redacted bundle
          before sharing on a public issue: addresses, names and DNS queries become consistent pseudonyms.
        </p>
      </section>
    </div>
  );
}
