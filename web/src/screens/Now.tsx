import { useEffect, useState } from "react";
import {
  fmtDuration,
  desktop,
  fmtTime,
  getIncidents,
  getNetworks,
  UnauthorizedError,
  type Status,
  type Coverage,
  type Incident,
  type Network,
} from "../api";
import Medusa from "../components/Medusa";
import LayerLadder, { buildRungs } from "../components/LayerLadder";
import CoverageBar from "../components/CoverageBar";
import { IncidentRow } from "../components/IncidentBadge";

interface Props {
  status: Status | null;
  watching: boolean;
  reconnect: () => void;
  onUnauthorized: () => void;
  navigate: (hash: string) => void;
}

export default function Now({ status, watching, reconnect, onUnauthorized, navigate }: Props) {
  const [recent, setRecent] = useState<Incident[]>([]);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [coverage, setCoverage] = useState<Coverage[]>([]);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const ctrl = new AbortController();
    const refresh = async () => {
      try {
        const since = new Date(Date.now() - 86400000).toISOString();
        const [incs, nets, res] = await Promise.all([
          getIncidents(12, ctrl.signal),
          getNetworks(1, ctrl.signal),
          fetch("/v1/coverage?since=" + encodeURIComponent(since), { signal: ctrl.signal, cache: "no-store" }),
        ]);
        if (!res.ok) throw new Error("Coverage unavailable");
        const body = await res.json();
        if (ctrl.signal.aborted) return;
        setCoverage(body.coverage ?? []);
        setRecent(incs.incidents ?? []);
        setNetworks(nets.networks ?? []);
        setError("");
      } catch (err) {
        if (ctrl.signal.aborted) return;
        if (err instanceof UnauthorizedError) onUnauthorized();
        else setError(String(err));
      }
    };
    void refresh();
    const timer = setInterval(refresh, 15000);
    return () => {
      ctrl.abort();
      clearInterval(timer);
    };
  }, [status?.incidents?.latest_id, status?.incidents?.open, status?.incidents?.latest_phase, retry, onUnauthorized]);

  if (!status)
    return (
      <div className="notice">
        Waiting for recorder data. Network status unknown.{" "}
        {desktop && <p>Start the LastGasp service or run <code>lastgasp serve --control</code> under your account. <a href="#/settings">Set up recording</a></p>}
        <button className="btn" onClick={reconnect}>
          Reconnect
        </button>
      </div>
    );
  const open =
    watching && status.incidents?.open && !error
      ? recent.find(
          (i) =>
            i.phase === "open" && (i.id === status.incidents?.latest_id || status.incidents?.latest_phase !== "open"),
        )
      : undefined;
  const verdict = open?.verdict;
  const rungs = buildRungs(verdict, watching ? status.probes : undefined);
  const suspect = rungs.some((r) => r.state === "suspect");
  const title = !watching
    ? "Network status unknown"
    : open
      ? verdict?.coverage_gap || verdict?.status === "unknown"
        ? "Cause unknown"
        : open.layer + " " + (open.kind === "degradation" ? "degradation" : "outage")
      : status.incidents?.open
        ? "Incident detected"
        : rungs.every((r) => r.state === "unknown")
          ? "Network status unknown"
          : suspect
            ? "Probe failure observed"
            : "No confirmed outage";
  const until = status.at;
  const since = new Date(Date.parse(until) - 86400000).toISOString();
  return (
    <>
      {error && (
        <div className="error-box" role="alert">
          {error}{" "}
          <button className="btn" onClick={() => setRetry(retry + 1)}>
            Retry
          </button>
        </div>
      )}
      <section className="signal">
        <div className="diagnosis">
          <div className="instrument">
            Network verdict {verdict?.confidence && " / " + verdict.confidence + " confidence"}
          </div>
          <h1 aria-live="polite">{title}</h1>
          <p>
            {verdict?.verdict ||
              (!watching
                ? "Live coverage is unavailable. Last update " + fmtTime(until) + "."
                : suspect
                  ? "A failed probe alone cannot establish an outage."
                  : "Unobserved layers remain unknown.")}
          </p>
          {verdict?.next_step && (
            <div className="action">
              <b>Next step</b>
              {verdict.next_step}
            </div>
          )}
          <div className="row">
            {open && (
              <a className="btn primary" href={"#/incident/" + encodeURIComponent(open.id)}>
                View incident ↗
              </a>
            )}
            <a className="btn" href="#/timeline">
              Timeline →
            </a>
            {open && (
              <span className="mono muted">
                Open · {fmtDuration((Date.parse(until) - Date.parse(open.started_at)) / 1000)}
              </span>
            )}
          </div>
        </div>
        <Medusa active={watching} states={rungs.map((r) => r.state)} />
      </section>
      <div className="readings">
        <section>
          <h2>Network layers</h2>
          <LayerLadder rungs={rungs} />
        </section>
        <section>
          <h2>Recorder</h2>
          <dl className="kv">
            <dt>Last update</dt>
            <dd>{fmtTime(until)}</dd>
            <dt>Coverage</dt>
            <dd>
              {watching
                ? "Watching"
                : status.current_coverage?.watching
                  ? "Unknown"
                  : status.current_coverage?.reason || "Unknown"}
            </dd>
            {status.capture && (
              <>
                <dt>Capture</dt>
                <dd>{status.capture.running ? "Running" : status.capture.enabled ? "Stopped" : "Disabled"}</dd>
                {status.capture.interface && <><dt>Capture adapter</dt><dd>{status.capture.interface}</dd></>}
                {!status.capture.running && status.capture.last_error && <><dt>Capture issue</dt><dd>{status.capture.last_error}</dd></>}
                <dt>Ring packets</dt>
                <dd>{status.capture.ring?.packets ?? "—"}</dd>
                <dt>Kernel drops</dt>
                <dd>{status.capture.kernel_drops ?? "—"}</dd>
              </>
            )}
            <dt>Version</dt>
            <dd>{status.version || "—"}</dd>
          </dl>
          <h3>Coverage · 24 hours</h3>
          <CoverageBar
            since={since}
            until={until}
            incidents={recent}
            coverage={coverage}
            onIncidentClick={(id) => navigate("#/incident/" + encodeURIComponent(id))}
          />
          <small className="muted">Hatching marks missing coverage.</small>
        </section>
      </div>
      <div className="grid-2" id="recent">
        <section className="card">
          <h2>Recent incidents</h2>
          {recent.length ? (
            recent.map((inc) => <IncidentRow inc={inc} key={inc.id} />)
          ) : (
            <p>No recent incidents available.</p>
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
        </section>
      </div>
    </>
  );
}
