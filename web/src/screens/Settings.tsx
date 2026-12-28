import { useEffect, useState } from "react";

type Draft = {
  Preset: string; Mode: string; Interface: string; CaptureInterface: string; Targets: string; Apps: string; DNS: string;
  RAM: number; Disk: number; Segment: number; Reserve: number; History: number;
  Consent: boolean; Cleanup: boolean;
};

type Plan = {
  Draft: Draft; Path: string; Interfaces: string[] | null; FreeMiB: number; CaptureAvailable: boolean;
  MemoryMiB: number; Recommendation: string; FirstRun: boolean; CaptureIssue: string;
};

declare global {
  interface Window {
    go: { main: { Settings: {
      Load(): Promise<Plan>;
      Review(draft: Draft): Promise<string>;
      Save(preview: string): Promise<void>;
      Restore(): Promise<void>;
    } } };
  }
}

const profiles: Record<string, [number, number, number, number]> = {
  lightweight: [32, 256, 8, 30],
  balanced: [128, 2048, 16, 90],
  advanced: [256, 10240, 64, 180],
};

export default function Settings() {
  const api = window.go.main.Settings;
  const [plan, setPlan] = useState<Plan>();
  const [preview, setPreview] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [rate, setRate] = useState(0);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setMessage("");
    try {
      await action();
    } catch (err) {
      setMessage(String(err));
    } finally {
      setBusy(false);
    }
  }
  async function load() {
    setPreview("");
    setPlan(await api.Load());
  }
  useEffect(() => { void run(load); }, []);
  if (!plan) return <div role="status">{message || "Loading settings…"}</div>;
  const d = plan.Draft;
  const change = (fields: Partial<Draft>) => {
    setPlan({ ...plan, Draft: { ...d, ...fields } });
    setMessage("");
  };
  const limit = (key: "RAM" | "Disk" | "Segment" | "Reserve" | "History", label: string) => (
    <label>{label}<input type="number" min="0" required value={d[key]}
      onChange={e => change({ [key]: Number(e.target.value), Preset: "custom" })} /></label>
  );
  return (
    <section className="card settings">
      <h1>{plan.FirstRun ? "Set up your recorder" : "Recorder settings"}</h1>
      {plan.FirstRun && <p>Health monitoring sends TCP and DNS probes to the configured targets. Closing this window leaves the recorder running.</p>}
      <p className="muted">{plan.Path} · Changes take effect after restart. Saving requires permission to edit this machine’s settings.</p>
      {preview ? <>
        <h2>Review changes</h2>
        <pre>{preview}</pre>
        <div className="row">
          <button className="btn primary" disabled={busy} onClick={() => run(async () => {
            await api.Save(preview);
            await load();
            setMessage("Saved. Restart the recorder to apply these settings.");
          })}>Save settings</button>
          <button className="btn" disabled={busy} onClick={() => setPreview("")}>Back</button>
        </div>
      </> : <form onSubmit={e => {
        e.preventDefault();
        void run(async () => setPreview(await api.Review(d)));
      }}>
        <fieldset disabled={busy}>
          <legend>Monitoring</legend>
          <label>Network interface<select value={d.Interface} onChange={e => change({ Interface: e.target.value })}>
            <option value="">Default route</option>
            {(plan.Interfaces || []).map(name => <option key={name}>{name}</option>)}
          </select></label>
          <label>DNS lookup<input required value={d.DNS} onChange={e => change({ DNS: e.target.value })} /></label>
          <label>Internet checks · host:port<input required value={d.Targets} onChange={e => change({ Targets: e.target.value })} /></label>
          <label>Optional application checks · host:port<input value={d.Apps} onChange={e => change({ Apps: e.target.value })} /></label>
          <p className="muted">Separate TCP endpoints with commas. Application checks test connectivity to the endpoint.</p>
        </fieldset>
        <fieldset disabled={busy}>
          <legend>Privacy and storage</legend>
          {!plan.CaptureAvailable && <p role="status">{plan.CaptureIssue} Health monitoring remains available.</p>}
          <label>Recording<select value={d.Mode} onChange={e => change({ Mode: e.target.value, Consent: false })}>
            <option value="health">Health only</option>
            <option disabled={!plan.CaptureAvailable} value="minimal">Diagnostic packets</option>
            <option disabled={!plan.CaptureAvailable} value="full">Full packets</option>
          </select></label>
          <label>Profile<select value={d.Preset} onChange={e => {
            const Preset = e.target.value;
            const profile = profiles[Preset];
            if (profile) {
              const [RAM, Disk, Segment, History] = profile;
              change({ Preset, RAM, Disk, Segment, History });
            } else change({ Preset });
          }}>
            <option value="custom">Custom</option>
            {Object.keys(profiles).map(name => <option key={name}>{name}</option>)}
          </select></label>
          {d.Mode !== "health" && <>
            <label>Capture adapter<select value={d.CaptureInterface} onChange={e => change({ CaptureInterface: e.target.value })}>
              <option value="">Follow monitored interface</option>
              {d.CaptureInterface && !plan.Interfaces?.includes(d.CaptureInterface) && <option value={d.CaptureInterface}>{d.CaptureInterface} (disconnected)</option>}
              {(plan.Interfaces || []).map(name => <option key={name}>{name}</option>)}
            </select></label>
            <label className="wide"><input type="checkbox" required checked={d.Consent} onChange={e => change({ Consent: e.target.checked })} />
              I’m authorized to capture traffic. Diagnostic packets can reveal DNS queries. Full packets may contain sensitive payloads.</label>
            {limit("RAM", "Packet RAM · MiB")}
            {limit("Disk", "Rolling disk · MiB (0 for RAM only)")}
            {d.Disk > 0 && <>
              {limit("Segment", "Segment · MiB (0 for automatic)")}
              <label>Retained bytes per second<input type="number" min="0" value={rate} onChange={e => setRate(Number(e.target.value))} /></label>
              {rate > 0 && <p>About {(d.Disk * 1048576 / rate / 60).toFixed(1)} minutes of history and {(rate * 86400 / 1e9).toFixed(2)} GB written daily before overhead.</p>}
            </>}
          </>}
          <p className="muted">
            {plan.MemoryMiB > 0 && plan.MemoryMiB.toLocaleString() + " MiB RAM · "}
            {plan.FreeMiB ? plan.FreeMiB.toLocaleString() + " MiB free on the database volume" : "Free space unavailable"}
            {plan.Recommendation && " · Recommended profile " + plan.Recommendation}
          </p>
          <label className="wide"><input type="checkbox" checked={d.Cleanup} onChange={e => change({ Cleanup: e.target.checked })} />
            Enable automatic history cleanup and pause writes when disk space is low.</label>
          {d.Cleanup && <>{limit("History", "Aggregate history · days")}{limit("Reserve", "Free-space reserve · MiB")}</>}
        </fieldset>
        <div className="row">
          <button className="btn primary" disabled={busy}>Review settings</button>
          <button type="button" className="btn" disabled={busy} onClick={() => run(load)}>Discard edits</button>
          <button type="button" className="btn" disabled={busy} onClick={() => {
            if (confirm("Restore the previous saved configuration? This replaces the current file.")) void run(async () => {
              await api.Restore();
              await load();
              setMessage("Previous settings restored. Restart the recorder to apply them.");
            });
          }}>Restore backup</button>
        </div>
      </form>}
      {message && <p role="status">{message}</p>}
    </section>
  );
}
