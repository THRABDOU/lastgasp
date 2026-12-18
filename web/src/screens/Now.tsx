import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  UnauthorizedError,
  fmtDuration,
  fmtTime,
  getIncident,
  getIncidents,
  getNetworks,
  getStatus,
  type Coverage,
  type Incident,
  type Network,
  type Status,
} from "../api";
import { openStatusStream } from "../sse";
import CoverageBar from "../components/CoverageBar";
import IncidentBadge, { incidentTone, IncidentRow } from "../components/IncidentBadge";
import LayerLadder, { buildRungs } from "../components/LayerLadder";

interface Props {
  onUnauthorized: () => void;
  navigate: (hash: string) => void;
}

export default function Now({ onUnauthorized, navigate }: Props) {
  const [status, setStatus] = useState<Status | null>(null);
  const [latest, setLatest] = useState<Incident | null>(null);
  const [recent, setRecent] = useState<Incident[]>([]);
  const [coverage, setCoverage] = useState<Coverage[]>([]);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [live, setLive] = useState(false);
  const [streamNote, setStreamNote] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const lastIncidentID = useRef("");

  const refreshIncident = useCallback(
    async (id: string) => {
      if (!id) {
        setLatest(null);
        return;
      }
      try {
        const env = await getIncident(id);
        setLatest(env.incident);
      } catch (err) {
        if (err instanceof UnauthorizedError) onUnauthorized();
        // a missing incident is not fatal for the Now screen
      }
    },
    [onUnauthorized],
  );

  const load = useCallback(async () => {
    try {
      const [st, incs, nets] = await Promise.all([getStatus(), getIncidents(12), getNetworks(1)]);
      setStatus(st);
      setRecent(incs.incidents || []);
      setNetworks(nets.networks || []);
      setError("");
      const latestID = st.incidents?.latest_id || incs.incidents?.[0]?.id || "";
      lastIncidentID.current = latestID;
      if (latestID) {
        const inList = incs.incidents?.find((i) => i.id === latestID);
        if (inList) setLatest(inList);
        void refreshIncident(latestID);
      } else {
        setLatest(null);
      }
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [onUnauthorized, refreshIncident]);

  useEffect(() => {
    void load();
    const t = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(t);
  }, [load]);

  // Coverage strip for the last 24h, refreshed with the status.
  const loadCoverage = useCallback(async () => {
    try {
      const until = new Date();
      const since = new Date(until.getTime() - 24 * 3600 * 1000);
      const res = await fetch(`/v1/coverage?since=${encodeURIComponent(since.toISOString())}`, { cache: "no-store" });
      if (res.status === 401) return;
      if (res.ok) {
        const body = (await res.json()) as { coverage?: Coverage[] };
        setCoverage(body.coverage || []);
      }
    } catch {
      // the strip is informational; ignore transient failures
    }
  }, []);

  useEffect(() => {
    void loadCoverage();
  }, [loadCoverage, status?.at]);

  // Live updates over SSE.
  useEffect(() => {
    const stream = openStatusStream(
      (ev) => {
        setLive(true);
        setStreamNote("");
        setStatus(ev.status);
        const id = ev.latest_incident_id || ev.status.incidents?.latest_id || "";
        if (id && id !== lastIncidentID.current) {
          lastIncidentID.current = id;
          void refreshIncident(id);
          void getIncidents(12).then((r) => setRecent(r.incidents || [])).catch(() => undefined);
        } else if (id && !latest) {
          void refreshIncident(id);
        }
      },
      (err) => {
        setLive(false);
        if (err instanceof Error) setStreamNote(err.message);
      },
    );
    return () => stream.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshIncident]);

  const rungs = useMemo(() => buildRungs(latest?.verdict ?? null, status?.probes), [latest, status]);

  if (loading && !status) return <div className="loading">Loading the current state…</div>;
  if (error && !status) {
    return (
      <div className="error-box">
        Could not read the LastGasp API: {error}
        <div style={{ marginTop: 10 }}>
          <button className="btn small" onClick={() => void load()}>
            Retry
          </button>
        </div>
      </div>
    );
  }
  if (!status) return <div className="empty">No status available.</div>;

  const openIncident = latest?.phase === "open" ? latest : null;
  const heroTone = openIncident ? incidentTone(openIncident) : "ok";
  const heroKicker = openIncident ? `Open incident · ${openIncident.layer} · started ${fmtTime(openIncident.started_at)}` : "Now";
  const heroSentence = openIncident
    ? openIncident.verdict?.verdict || `${openIncident.layer} is ${openIncident.kind === "degradation" ? "degraded" : "broken"}.`
    : "Everything looks healthy.";
  const lastEnded = latest && latest.phase !== "open" ? (latest.ended_at || latest.closed_at) : undefined;
  const lastVerdict = latest && latest.phase !== "open" ? latest.verdict : null;

  const until = status.at || new Date().toISOString();
  const since = new Date(new Date(until).getTime() - 24 * 3600 * 1000).toISOString();

  return (
    <div>
      {!status.daemon_running && (
        <div className="notice">
          The daemon is not running right now. This is the last recorded state from the database
          {status.db_path ? ` (${status.db_path})` : ""}; live updates resume when the daemon starts.
        </div>
      )}
      {error && (
        <div className="error-box">
          Refreshing failed: {error}{" "}
          <button className="btn small" onClick={() => void load()}>
            Retry
          </button>
        </div>
      )}

      <section className={`verdict-hero ${heroTone}`}>
        <div className="verdict-kicker">{heroKicker}</div>
        <p className="verdict-sentence">{heroSentence}</p>
        <div className="verdict-meta">
          {openIncident ? (
            <>
              {openIncident.verdict?.confidence && <span>Confidence: {openIncident.verdict.confidence}</span>}
              {openIncident.verdict?.duration_s !== undefined && <span>Duration: {fmtDuration(openIncident.verdict.duration_s)}</span>}
              <a className="btn small" href={`#/incident/${encodeURIComponent(openIncident.id)}`}>
                Open incident →
              </a>
            </>
          ) : (
            <span>
              {status.daemon_running ? "Watching the network ladder." : "Daemon stopped."}
              {status.coverage?.covered_fraction !== undefined && status.coverage.covered_fraction < 0.999 && (
                <>{" "}Some of the window was not watched — see the timeline.</>
              )}
            </span>
          )}
          <a className="btn small" href="#/timeline">
            Timeline →
          </a>
        </div>
      </section>

      {lastVerdict && latest && (
        <div className="card" style={{ marginBottom: 18 }}>
          <h2>Last incident</h2>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
            <div>
              <div style={{ fontWeight: 600 }}>{lastVerdict.verdict || `${latest.layer} incident`}</div>
              <div className="muted small" style={{ marginTop: 4 }}>
                {fmtTime(latest.started_at)} → {fmtTime(lastEnded)} · {fmtDuration(lastVerdict.duration_s)} · confidence {lastVerdict.confidence || "—"}
              </div>
            </div>
            <div className="row">
              <IncidentBadge tone={incidentTone(latest)}>{latest.layer}</IncidentBadge>
              <a className="btn small" href={`#/incident/${encodeURIComponent(latest.id)}`}>
                Details
              </a>
            </div>
          </div>
        </div>
      )}

      <div className="grid-2">
        <section className="card">
          <h2>Network ladder</h2>
          <LayerLadder rungs={rungs} />
          <p className="muted small" style={{ margin: "12px 0 0" }}>
            Lowest broken rung wins: the ladder is read from the link up. A ruled-out layer was tested and was fine while the failure was happening.
            {latest?.verdict?.next_step && (
              <>
                {" "}
                <strong style={{ color: "var(--text)" }}>Next step:</strong> {latest.verdict.next_step}
              </>
            )}
          </p>
        </section>

        <div>
          <section className="card">
            <h2>Coverage · last 24 h</h2>
            <CoverageBar
              since={since}
              until={until}
              coverage={coverage}
              incidents={recent}
              onIncidentClick={(id) => navigate(`#/incident/${encodeURIComponent(id)}`)}
            />
            <div className="tl-legend" style={{ marginTop: 10 }}>
              <span>
                <span className="swatch" style={{ background: "var(--ok)" }} /> incident
              </span>
              <span>
                <span className="swatch gap" /> not watching
              </span>
              {status.coverage && (
                <span>
                  watched {fmtDuration(status.coverage.watching_s)} · {status.coverage.gaps || 0} gap{(status.coverage.gaps || 0) === 1 ? "" : "s"}
                </span>
              )}
            </div>
            {status.current_coverage && !status.current_coverage.watching && (
              <div className="notice" style={{ marginTop: 12, marginBottom: 0 }}>
                Not watching right now: {status.current_coverage.reason || "paused"}
              </div>
            )}
          </section>

          <section className="card">
            <h2>Current network</h2>
            <dl className="kv">
              <dt>Interface</dt>
              <dd className="mono">{status.active_iface || "—"}</dd>
              <dt>Gateway</dt>
              <dd className="mono">{status.gateway || "—"}</dd>
              <dt>DNS</dt>
              <dd className="mono">{status.dns && status.dns.length ? status.dns.join(", ") : "—"}</dd>
              <dt>Network</dt>
              <dd className="mono">{status.network || "—"}</dd>
              <dt>Wi-Fi</dt>
              <dd>{status.ssid || "—"}</dd>
              <dt>Since</dt>
              <dd>
                {status.started_at ? fmtTime(status.started_at) : "—"}
                {status.uptime_s ? <span className="muted"> · up {fmtDuration(status.uptime_s)}</span> : null}
              </dd>
              {networks[0]?.gateway_mac && (
                <>
                  <dt>Gateway MAC</dt>
                  <dd className="mono">{networks[0].gateway_mac}</dd>
                </>
              )}
            </dl>
            <div className="muted small" style={{ marginTop: 10 }}>
              {status.version ? `LastGasp ${status.version} · ` : ""}
              {live ? (
                <>
                  <span className="live-dot" /> live
                </>
              ) : (
                <>
                  <span className="live-dot off" /> {status.daemon_running ? "reconnecting…" : "offline"}
                  {streamNote ? ` (${streamNote})` : ""}
                </>
              )}
            </div>
          </section>
        </div>
      </div>

      <section className="card" style={{ marginTop: 18 }}>
        <h2>Recent incidents</h2>
        {recent.length === 0 ? (
          <div className="empty">No incidents recorded. That is either a very good day or the daemon has not been running for long.</div>
        ) : (
          <div className="inc-list">
            {recent.map((inc) => (
              <IncidentRow key={inc.id} inc={inc} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
